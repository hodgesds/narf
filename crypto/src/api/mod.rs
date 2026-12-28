// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Related Linux source (v7.4-rc5): crypto/api.c, crypto/algapi.c,
// crypto/testmgr.c, crypto/hmac.c, include/linux/crypto.h.
//   https://github.com/torvalds/linux/tree/v7.4-rc5/crypto
// Linux kernel credits: see LICENSES.md.

//! Algorithm registry and dispatch (the Linux crypto API).
//!
//! Until this module, every NARF caller named its implementation
//! directly (`crate::gcm::seal`, `sha2::Sha256`), so a hardware
//! engine such as the AMD CCP had nowhere to plug in, and spec
//! §3.5's promise that an accelerator "changes only the
//! implementation underneath" had no mechanism. This is that
//! mechanism, shaped like Linux's:
//!
//! - Implementations register under an **algorithm name**
//!   (`"cbc(aes)"`) with a unique **driver name**
//!   (`"cbc-aes-ccp"`) and a **priority** ([`register`]). The
//!   software set ([`generic`]) registers at
//!   [`PRIORITY_GENERIC`]; CPU-instruction paths sit at
//!   [`PRIORITY_CPU`], offload engines at [`PRIORITY_OFFLOAD`].
//! - Every registration runs the algorithm's known-answer
//!   vectors first ([`testmgr`], Linux `alg_test`). An
//!   implementation that fails is kept for inspection but never
//!   selected; a name with no vectors is refused, so nothing
//!   untested is ever handed out.
//! - Callers allocate a handle by name ([`alloc_hash`],
//!   [`alloc_skcipher`], [`alloc_aead`]) and get the
//!   highest-priority tested implementation, or name one driver
//!   explicitly (`alloc_*_driver`).
//! - Requests are asynchronous (Linux `ahash`/`skcipher`/`aead`
//!   requests): each returns a [`CryptoFuture`] owning its
//!   buffers, so an offload engine can run while the caller
//!   awaits. Software implementations return ready futures; the
//!   `*_sync` helpers poll to completion for callers that cannot
//!   await.
//! - `hmac(<hash>)` is a template: asking for it when nothing is
//!   registered under that name instantiates it over the best
//!   registered hash, self-tests it and registers it (Linux
//!   `crypto_lookup_template`). The block-cipher modes are templates
//!   too ([`templates_sym`]): `ecb`, `cbc`, `ctr`, `xctr`, `cts`, `xts`,
//!   `lrw`, `essiv`, `cmac`, `xcbc`, `cbcmac`, `gcm`/`gcm_base`,
//!   `ccm`/`ccm_base`, `rfc4106`, `rfc4543` and `rfc4309`, over the
//!   single-block ciphers ([`Kind::Cipher`], Linux `crypto_cipher`:
//!   `aes`, `des`, `des3_ede`, `cipher_null`) and over each other, as
//!   Linux composes them. A name a dedicated driver serves resolves to
//!   that driver; a template is instantiated only on a miss. An instance
//!   records the entries it was built on (Linux's spawns): registering
//!   an implementation of an inner's name at an equal or higher priority
//!   retires the instances built on the old one, and unregistering an
//!   inner retires them too, so the next lookup builds over the best.
//! - Besides hashes, skciphers and AEADs the registry carries the
//!   asymmetric and generator types: signatures ([`Kind::Sig`],
//!   Linux `crypto_sig`), key agreement ([`Kind::Kpp`], `crypto_kpp`),
//!   raw public-key encryption ([`Kind::Akcipher`], `crypto_akcipher`),
//!   deterministic random bit generators ([`Kind::Rng`], `crypto_rng`)
//!   and key encapsulation ([`Kind::Kem`], a NARF type for ML-KEM and
//!   its hybrids; Linux has no KEM type).
//! - An implementation registered above [`PRIORITY_GENERIC`] is also
//!   cross-checked against the generic implementation of the same
//!   name on pseudorandom keys, IVs and lengths
//!   ([`testmgr::fuzz`], Linux `CONFIG_CRYPTO_SELFTESTS_FULL`), so a
//!   CPU or engine path that is right only for the vectors' lengths
//!   is refused.
//! - [`list`] is `/proc/crypto`; [`hwaccel_status`] is spec
//!   §3.5's report of what is accelerated.

pub mod asym;
pub(crate) mod asym_kat;
mod asym_tmpl;
pub mod drbg;
pub mod generic;
pub mod jent;
mod stream;
pub mod templates_net;
mod templates_sym;
pub mod testmgr;
mod units;
pub mod user;

pub use stream::HashStream;

use alloc::boxed::Box;
use alloc::format;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::future::Future;
use core::pin::Pin;
use core::task::{Context, Poll, Waker};

use narf_lib::shared_alloc::SharedAllocScope;
use narf_lib::sync::{IrqSafeSpinLock, Once};
use narf_lib::tcb_arena::{TcbArc, TcbString, TcbVec};
use zeroize::Zeroizing;

/// Priority of the portable software set (Linux `*-generic`: 100).
pub const PRIORITY_GENERIC: u32 = 100;
/// Priority of offload engines (Linux `CCP_CRA_PRIORITY`: 300).
pub const PRIORITY_OFFLOAD: u32 = 300;
/// Priority of CPU-instruction implementations (AES-NI, ARMv8 CE;
/// Linux registers these at 300–400 and above the CCP).
pub const PRIORITY_CPU: u32 = 400;

/// Errors from the registry and from requests.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum CryptoError {
    /// No tested implementation under that name (`-ENOENT`).
    NotFound,
    /// Key length or content the algorithm does not take.
    BadKey,
    /// IV / nonce length wrong for the algorithm.
    BadIv,
    /// Data length the mode cannot process (not a block multiple,
    /// shorter than the minimum, tag length out of range).
    BadLength,
    /// AEAD tag did not verify (`-EBADMSG`).
    Auth,
    /// Registration conflicts with an existing driver name, or the
    /// kind does not match the algorithm name's kind.
    Duplicate,
    /// The implementation failed its known-answer self-test.
    SelfTest,
    /// An offload engine reported a failure.
    Hardware,
    /// The handle needs a key and has none.
    NoKey,
    /// The request needs fresh randomness and no entropy source is
    /// available (a module build, or the sources failed).
    Entropy,
}

/// Algorithm type (Linux `CRYPTO_ALG_TYPE_*`).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Kind {
    /// Message digest or keyed MAC (`ahash`).
    Hash,
    /// Symmetric cipher in a mode (`skcipher`).
    Skcipher,
    /// Authenticated encryption (`aead`).
    Aead,
    /// Digital signature (`sig`).
    Sig,
    /// Key-agreement protocol primitive (`kpp`).
    Kpp,
    /// Raw public-key encryption (`akcipher`; RSA).
    Akcipher,
    /// Deterministic random bit generator (`rng`).
    Rng,
    /// Key encapsulation mechanism (NARF; ML-KEM and hybrids).
    Kem,
    /// Single-block cipher (`cipher`, Linux `crypto_cipher`): the block
    /// function the mode templates are built on. Synchronous.
    Cipher,
}

impl Kind {
    /// The `type` line `/proc/crypto` prints (Linux type names; `kem`
    /// is NARF's own).
    pub const fn proc_name(self) -> &'static str {
        match self {
            Kind::Hash => "ahash",
            Kind::Skcipher => "skcipher",
            Kind::Aead => "aead",
            Kind::Sig => "sig",
            Kind::Kpp => "kpp",
            Kind::Akcipher => "akcipher",
            Kind::Rng => "rng",
            Kind::Kem => "kem",
            Kind::Cipher => "cipher",
        }
    }
}

/// Cipher direction.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Dir {
    /// Encrypt / seal.
    Encrypt,
    /// Decrypt / open.
    Decrypt,
}

/// An in-flight request. Resolves to the digest, the transformed
/// data, or for AEAD the ciphertext with its tag appended (seal)
/// or the plaintext (open).
pub type CryptoFuture = Pin<Box<dyn Future<Output = Result<Vec<u8>, CryptoError>> + Send>>;

/// A ready future (what software implementations return).
pub fn ready(r: Result<Vec<u8>, CryptoError>) -> CryptoFuture {
    Box::pin(core::future::ready(r))
}

/// Poll `fut` to completion on this CPU with no executor
/// (`crypto_wait_req` for a synchronous caller). Software
/// implementations finish on the first poll; an offload request
/// finishes when its engine's completion arrives (interrupt or
/// polled engine), so this spins until then.
pub fn run_sync(fut: CryptoFuture) -> Result<Vec<u8>, CryptoError> {
    let mut fut = fut;
    let mut cx = Context::from_waker(Waker::noop());
    loop {
        if let Poll::Ready(r) = fut.as_mut().poll(&mut cx) {
            return r;
        }
        narf_lib::sync::service_masked_spin();
        core::hint::spin_loop();
    }
}

/// Static description of an implementation (`struct crypto_alg`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AlgInfo {
    /// Algorithm name, e.g. `"cbc(aes)"` (`cra_name`).
    pub name: String,
    /// Implementation name, unique, e.g. `"cbc-aes-generic"`
    /// (`cra_driver_name`).
    pub driver: String,
    /// Selection priority (`cra_priority`).
    pub priority: u32,
    /// Type.
    pub kind: Kind,
    /// Block size in bytes (1 for stream modes).
    pub block_size: usize,
    /// Digest size (hash), maximum tag size (AEAD), maximum
    /// signature size (sig), shared-secret size (kpp, kem), modulus
    /// size or 0 when key-dependent (akcipher), seed size (rng); 0 for
    /// skciphers and ciphers.
    pub out_size: usize,
    /// IV / nonce size; 0 for hashes.
    pub iv_size: usize,
    /// Accepted key lengths. Empty for an unkeyed hash, for the
    /// asymmetric kinds, whose implementations validate their own key
    /// encodings, and for an AEAD keyed with an encoded blob (`authenc`).
    /// A hash whose list contains 0 takes an optional key (Linux
    /// `CRYPTO_ALG_OPTIONAL_KEY`, e.g. `blake2b-*`): without `setkey` it
    /// digests unkeyed.
    pub key_sizes: Vec<usize>,
    /// Runs on an offload engine (`CRYPTO_ALG_ASYNC`).
    pub offload: bool,
}

/// Hash / MAC implementation (`ahash_alg`: one-shot `digest`).
pub trait HashImpl: Send + Sync {
    /// Digest `data`, keyed with `key` for a MAC (empty for a plain
    /// hash; the registry has already checked its length).
    fn digest(&self, key: &[u8], data: Vec<u8>) -> CryptoFuture;
}

/// Symmetric cipher implementation (`skcipher_alg`).
pub trait SkcipherImpl: Send + Sync {
    /// Encrypt or decrypt `data`. Key and IV lengths are checked by
    /// the registry; the data length is the implementation's to
    /// check.
    fn crypt(&self, key: &[u8], iv: &[u8], data: Vec<u8>, dir: Dir) -> CryptoFuture;

    /// Transform `data` in place, synchronously, as consecutive data
    /// units of `unit` bytes, unit `i` under the IV at
    /// `ivs[i * iv_size..]`: the run of one-request-per-sector that a
    /// disk-encryption caller issues (dm-crypt's `skcipher_request` per
    /// sector), handed over at once so a CPU path expands its key and
    /// enters its SIMD section once per run, not per sector. Must equal
    /// one [`SkcipherImpl::crypt`] per unit. `None` (the default): no
    /// synchronous path, as for an offload engine; the caller then
    /// issues one `crypt` request per unit ([`SkcipherTfm::crypt_units_sync`]).
    /// The registry has checked the key, the IV array length and that
    /// `unit` divides `data`.
    fn crypt_units(
        &self,
        _key: &[u8],
        _ivs: &[u8],
        _unit: usize,
        _data: &mut [u8],
        _dir: Dir,
    ) -> Option<Result<(), CryptoError>> {
        None
    }
}

/// AEAD implementation (`aead_alg`).
pub trait AeadImpl: Send + Sync {
    /// Seal (`data` is plaintext; result is ciphertext ‖ tag of
    /// `tag_len` bytes) or open (`data` is ciphertext ‖ tag; result
    /// is plaintext, or [`CryptoError::Auth`]).
    fn crypt(
        &self,
        key: &[u8],
        nonce: &[u8],
        aad: Vec<u8>,
        data: Vec<u8>,
        tag_len: usize,
        dir: Dir,
    ) -> CryptoFuture;

    /// Whether `tag_len` is acceptable (`setauthsize`).
    fn tag_ok(&self, tag_len: usize) -> bool;
}

/// Signature implementation (`sig_alg`). Keys are byte strings in the
/// algorithm's documented encoding: for `ecdsa-nist-p256` the 32-byte
/// scalar and the 65-byte uncompressed SEC1 point, for `ed25519` the
/// RFC 8032 32-byte seed and public key, for ML-DSA the FIPS 204
/// 32-byte seed ξ and the encoded public key.
pub trait SigImpl: Send + Sync {
    /// The public key of private key `sk`.
    fn public_key(&self, sk: &[u8]) -> CryptoFuture;

    /// Sign `msg` (for ECDSA the message digest, as Linux's `sig`
    /// API takes it) under `sk` with context string `ctx` (FIPS 204 /
    /// 205; schemes without contexts refuse a non-empty one with
    /// [`CryptoError::BadLength`]). `rnd` is the per-signature
    /// randomness the scheme draws ([`SigImpl::rnd_len`] bytes);
    /// empty selects the deterministic variant where there is one.
    fn sign(&self, sk: &[u8], msg: Vec<u8>, ctx: &[u8], rnd: &[u8]) -> CryptoFuture;

    /// Verify `sig` over `msg` under `pk`: resolves to an empty vector
    /// when it verifies and [`CryptoError::Auth`] when it does not.
    fn verify(&self, pk: &[u8], msg: Vec<u8>, ctx: &[u8], sig: Vec<u8>) -> CryptoFuture;

    /// Bytes of randomness a hedged signature takes (0: the scheme is
    /// deterministic only).
    fn rnd_len(&self) -> usize;

    /// Whether [`SigImpl::sign`] is implemented (a verify-only engine or
    /// build returns false and its `sign` fails with
    /// [`CryptoError::NotFound`]).
    fn can_sign(&self) -> bool {
        true
    }
}

/// Key-agreement implementation (`kpp_alg`): ECDH, X25519.
pub trait KppImpl: Send + Sync {
    /// The public value for `secret` (`crypto_kpp_generate_public_key`).
    fn public_key(&self, secret: &[u8]) -> CryptoFuture;

    /// The shared secret of `secret` and the peer's public value
    /// (`crypto_kpp_compute_shared_secret`). An invalid peer value
    /// (off the curve, a low-order point giving an all-zero X25519
    /// result) is [`CryptoError::BadKey`].
    fn shared_secret(&self, secret: &[u8], peer: Vec<u8>) -> CryptoFuture;
}

/// Raw public-key encryption (`akcipher_alg`): textbook RSA, as
/// Linux's `rsa` (`crypto/rsa.c`), with keys as DER `RSAPublicKey` /
/// `RSAPrivateKey` (`crypto/rsa_helper.c`). Padding schemes are
/// templates over it.
pub trait AkcipherImpl: Send + Sync {
    /// `m^e mod n` under public key `pk`.
    fn encrypt(&self, pk: &[u8], data: Vec<u8>) -> CryptoFuture;
    /// `c^d mod n` under private key `sk`.
    fn decrypt(&self, sk: &[u8], data: Vec<u8>) -> CryptoFuture;
}

/// Running DRBG state (`struct crypto_rng` instance data).
pub trait RngState: Send {
    /// Reseed with fresh `entropy` and optional additional input.
    fn reseed(&mut self, entropy: &[u8], addtl: &[u8]) -> Result<(), CryptoError>;
    /// Fill `out`, mixing in `addtl` (SP 800-90A `Generate`).
    fn generate(&mut self, addtl: &[u8], out: &mut [u8]) -> Result<(), CryptoError>;
    /// Test mode (`crypto_rng_set_entropy`): the instance's own
    /// reseeds take `entropy` and draw nothing from the kernel, so a
    /// known-answer test is deterministic. A no-op for generators
    /// without internal reseeding.
    fn set_entropy(&mut self, entropy: &[u8]) {
        let _ = entropy;
    }
}

/// DRBG implementation (`rng_alg`).
pub trait RngImpl: Send + Sync {
    /// Instantiate from `seed` (entropy input ‖ nonce) and a
    /// personalization string.
    fn instantiate(&self, seed: &[u8], pers: &[u8]) -> Result<Box<dyn RngState>, CryptoError>;
    /// Instantiate from fresh kernel entropy (`crypto_rng_reset` with
    /// no seed): `seed_len` bytes by default. A DRBG overrides this to
    /// gather its seed as Linux does.
    fn instantiate_fresh(
        &self,
        seed_len: usize,
        pers: &[u8],
    ) -> Result<Box<dyn RngState>, CryptoError> {
        let seed = fresh(seed_len)?;
        self.instantiate(&seed, pers)
    }
}

/// Byte lengths of a KEM's objects.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct KemSizes {
    /// Key-generation seed (ML-KEM: `d ‖ z`, 64).
    pub seed: usize,
    /// Encapsulation (public) key.
    pub ek: usize,
    /// Decapsulation (private) key.
    pub dk: usize,
    /// Encapsulation randomness (ML-KEM: `m`, 32).
    pub m: usize,
    /// Ciphertext.
    pub ct: usize,
    /// Shared secret.
    pub ss: usize,
}

/// Key-encapsulation implementation. Deterministic in its inputs
/// (FIPS 203's `_internal` functions): the handle supplies the
/// randomness, so self-tests can pin outputs.
pub trait KemImpl: Send + Sync {
    /// Object sizes.
    fn sizes(&self) -> KemSizes;
    /// Key pair from `seed`: resolves to `ek ‖ dk`.
    fn keygen(&self, seed: &[u8]) -> CryptoFuture;
    /// Encapsulate to `ek` with randomness `m`: resolves to `ct ‖ ss`.
    /// An `ek` that fails the FIPS 203 input check is
    /// [`CryptoError::BadKey`].
    fn encaps(&self, ek: &[u8], m: &[u8]) -> CryptoFuture;
    /// Decapsulate `ct` with `dk`: resolves to the shared secret. A
    /// well-sized but invalid `ct` yields the implicit-rejection
    /// secret, not an error.
    fn decaps(&self, dk: &[u8], ct: Vec<u8>) -> CryptoFuture;
}

/// Single-block cipher implementation (`cipher_alg`, Linux
/// `crypto_cipher`): the block function the mode templates
/// ([`templates_sym`]) build on. Synchronous, as Linux's is; an offload
/// engine registers modes, not a cipher.
pub trait CipherImpl: Send + Sync {
    /// Expand `key` (`cia_setkey`); the registry has checked its length
    /// against [`AlgInfo::key_sizes`].
    fn expand(&self, key: &[u8]) -> Result<Box<dyn CipherKey>, CryptoError>;
}

/// An expanded cipher key: the block function under it (`cia_encrypt` /
/// `cia_decrypt`, applied to each block of a run). Implementations zero
/// their schedule when dropped.
pub trait CipherKey: Send + Sync {
    /// Encrypt each whole block of `blocks` in place, independently (the
    /// caller passes a multiple of the block size).
    fn encrypt(&self, blocks: &mut [u8]);
    /// Decrypt each whole block of `blocks` in place.
    fn decrypt(&self, blocks: &mut [u8]);
}

/// An implementation of one of the kinds.
#[derive(Clone)]
pub enum Imp {
    /// Hash / MAC.
    Hash(Arc<dyn HashImpl>),
    /// Symmetric cipher.
    Skcipher(Arc<dyn SkcipherImpl>),
    /// AEAD.
    Aead(Arc<dyn AeadImpl>),
    /// Signature.
    Sig(Arc<dyn SigImpl>),
    /// Key agreement.
    Kpp(Arc<dyn KppImpl>),
    /// Raw public-key encryption.
    Akcipher(Arc<dyn AkcipherImpl>),
    /// DRBG.
    Rng(Arc<dyn RngImpl>),
    /// KEM.
    Kem(Arc<dyn KemImpl>),
    /// Single-block cipher.
    Cipher(Arc<dyn CipherImpl>),
}

impl core::fmt::Debug for Imp {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match self {
            Imp::Hash(_) => "Imp::Hash",
            Imp::Skcipher(_) => "Imp::Skcipher",
            Imp::Aead(_) => "Imp::Aead",
            Imp::Sig(_) => "Imp::Sig",
            Imp::Kpp(_) => "Imp::Kpp",
            Imp::Akcipher(_) => "Imp::Akcipher",
            Imp::Rng(_) => "Imp::Rng",
            Imp::Kem(_) => "Imp::Kem",
            Imp::Cipher(_) => "Imp::Cipher",
        })
    }
}

impl Imp {
    /// [`narf_memory::debug_assert_shared`] of the implementation.
    fn assert_shared(&self) {
        match self {
            Imp::Hash(i) => narf_memory::debug_assert_shared(&**i),
            Imp::Skcipher(i) => narf_memory::debug_assert_shared(&**i),
            Imp::Aead(i) => narf_memory::debug_assert_shared(&**i),
            Imp::Sig(i) => narf_memory::debug_assert_shared(&**i),
            Imp::Kpp(i) => narf_memory::debug_assert_shared(&**i),
            Imp::Akcipher(i) => narf_memory::debug_assert_shared(&**i),
            Imp::Rng(i) => narf_memory::debug_assert_shared(&**i),
            Imp::Kem(i) => narf_memory::debug_assert_shared(&**i),
            Imp::Cipher(i) => narf_memory::debug_assert_shared(&**i),
        }
    }

    fn kind(&self) -> Kind {
        match self {
            Imp::Hash(_) => Kind::Hash,
            Imp::Skcipher(_) => Kind::Skcipher,
            Imp::Aead(_) => Kind::Aead,
            Imp::Sig(_) => Kind::Sig,
            Imp::Kpp(_) => Kind::Kpp,
            Imp::Akcipher(_) => Kind::Akcipher,
            Imp::Rng(_) => Kind::Rng,
            Imp::Kem(_) => Kind::Kem,
            Imp::Cipher(_) => Kind::Cipher,
        }
    }
}

/// Self-test outcome.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum TestState {
    /// Every vector matched; the implementation may be selected.
    Passed,
    /// A vector mismatched or errored; never selected.
    Failed,
}

#[derive(Debug)]
struct Entry {
    info: AlgInfo,
    imp: Imp,
    state: TestState,
    /// Built by a template on a lookup (`CRYPTO_ALG_INSTANCE`), not
    /// registered by a driver: the registry may take it down and build
    /// it again over other inners.
    instance: bool,
}

static ALGS: IrqSafeSpinLock<TcbVec<TcbArc<Entry>>> = IrqSafeSpinLock::new(TcbVec::new());
static GENERIC: Once = Once::new();
static CPU: Once = Once::new();
static RNG: Once = Once::new();

/// Register (and self-test) the generic software set.
fn ensure_generic_only() {
    GENERIC.call_once(|| {
        let _ = generic::register_all();
    });
}

/// Register (and self-test) the generic software set and then the
/// CPU-instruction implementations this machine supports
/// ([`crate::arch::register_all`]), the first time anything looks an
/// algorithm up, so every name with vectors always has a tested
/// fallback and the fastest tested path is what lookups return (Linux
/// registers these from `subsys_initcall` and `module_init`).
///
/// Two gates, not one: a CPU registration cross-checks against the
/// generic set ([`register`] calls [`ensure_generic_only`]), which
/// must not re-enter the gate that is running the CPU registrations.
fn ensure_generic() {
    let _shared = SharedAllocScope::enter();
    ensure_generic_only();
    CPU.call_once(|| {
        let _ = crate::arch::register_all();
    });
    // The random number generators last: `jitterentropy_rng` (if the
    // timer passes its power-up test), then the DRBGs, which mix it
    // into their seeds and which need the hash and cipher set above.
    RNG.call_once(|| {
        let _ = jent::register();
        let _ = drbg::register_all();
    });
}

/// Template instances and the registered entries each was built on
/// (Linux's `crypto_spawn`s): `(instance driver, inners)`. Instances a
/// template module tracks itself ([`asym_tmpl`]) or never retires
/// ([`templates_net`]) are not here.
static SPAWNS: IrqSafeSpinLock<TcbVec<(TcbString, TcbVec<TcbArc<Entry>>)>> =
    IrqSafeSpinLock::new(TcbVec::new());

/// The tested generic implementation of `name`, if any.
///
/// The generic set registers no `hmac(<hash>)`: it is a template, and
/// an instance takes its inner hash's priority, so once a CPU or
/// offload `<hash>` outranks the generic one no generic-priority
/// instance ever exists. For that name the reference is the template
/// over the generic `<hash>`, built here and not registered, as
/// Linux's testmgr compares an `hmac(...)` driver with
/// `hmac-<hash>-lib` / `hmac(<hash>-lib)` (its `generic_driver`). The
/// block-cipher mode templates are handled the same way
/// ([`templates_sym::reference`]): `lrw(aes)` over a CPU `ecb(aes)` is
/// compared with `lrw` over `ecb-aes-generic`.
fn generic_of(name: &str, kind: Kind) -> Option<TcbArc<Entry>> {
    let found = ALGS
        .lock()
        .iter()
        .find(|e| {
            e.info.name == name
                && e.info.kind == kind
                && e.info.priority == PRIORITY_GENERIC
                && e.state == TestState::Passed
        })
        .cloned();
    if found.is_some() {
        return found;
    }
    if kind == Kind::Hash && name.starts_with("hmac(") {
        return hmac_reference(name);
    }
    templates_sym::reference(name, kind)
}

/// `hmac(<hash>)` over the generic `<hash>`, unregistered.
fn hmac_reference(name: &str) -> Option<TcbArc<Entry>> {
    let inner = name.strip_prefix("hmac(")?.strip_suffix(')')?;
    let base = generic_of(inner, Kind::Hash)?;
    // `lookup` refuses the template over a keyed hash too.
    if !base.info.key_sizes.is_empty() {
        return None;
    }
    let Imp::Hash(h) = &base.imp else {
        return None;
    };
    Some(TcbArc::new(Entry {
        info: AlgInfo {
            name: String::from(name),
            driver: format!("hmac({})", base.info.driver),
            priority: PRIORITY_GENERIC,
            kind: Kind::Hash,
            block_size: base.info.block_size,
            out_size: base.info.out_size,
            iv_size: 0,
            key_sizes: Vec::new(),
            offload: false,
        },
        imp: Imp::Hash(Arc::new(generic::Hmac {
            inner: h.clone(),
            block: base.info.block_size,
        })),
        state: TestState::Passed,
        instance: true,
    }))
}

/// Register an implementation (`crypto_register_alg`): refuses a
/// taken driver name, a kind that disagrees with `info.kind`, or an
/// algorithm with no self-test vectors under its name or driver name
/// (Linux `alg_test` looks up both); runs the vectors, then adds the
/// entry either way, returning [`CryptoError::SelfTest`] if it
/// failed (it is kept, marked failed, never selected).
///
/// A registration that passes retires the template instances built on
/// any other implementation of its name whose priority is not above its
/// own (`crypto_alg_finish_registration`), so the next lookup of such a
/// template builds over the newcomer.
///
/// Users of every domain (KEYS for dm-crypt, the network, drivers) call
/// through the implementation: what is in `imp` is shared memory
/// (`narf_lib::sync::shared_arc`).
pub fn register(info: AlgInfo, imp: Imp) -> Result<(), CryptoError> {
    register_as(info, imp, false)
}

fn register_as(info: AlgInfo, imp: Imp, instance: bool) -> Result<(), CryptoError> {
    // A template is instantiated by whoever first asks for it and then serves
    // every other user of the API, each in its own domain.
    imp.assert_shared();
    let _shared = SharedAllocScope::enter();
    let info = info.clone();
    if imp.kind() != info.kind
        || !(testmgr::has_vectors(&info.name) || testmgr::has_vectors(&info.driver))
    {
        return Err(CryptoError::Duplicate);
    }
    if ALGS.lock().iter().any(|e| e.info.driver == info.driver) {
        return Err(CryptoError::Duplicate);
    }
    let mut passed = testmgr::run(&info, &imp) && units::consistent(&info, &imp);
    if passed && info.priority > PRIORITY_GENERIC {
        ensure_generic_only();
        if let Some(reference) = generic_of(&info.name, info.kind) {
            passed = testmgr::fuzz(&info, &imp, &reference.imp, testmgr::REGISTER_FUZZ_ITERS);
        }
    }
    let state = if passed {
        TestState::Passed
    } else {
        TestState::Failed
    };
    let entry = TcbArc::new(Entry {
        info,
        imp,
        state,
        instance,
    });
    {
        let mut algs = ALGS.lock();
        if algs.iter().any(|e| e.info.driver == entry.info.driver) {
            return Err(CryptoError::Duplicate);
        }
        algs.push(entry.clone());
    }
    if state == TestState::Failed {
        return Err(CryptoError::SelfTest);
    }
    retire_displaced(&entry);
    Ok(())
}

/// Register a template instance a template module retires itself
/// ([`asym_tmpl`]) or that names its inners in its driver name
/// ([`templates_net`]; [`user::set_priority`] finds those by name).
fn register_spawned(info: AlgInfo, imp: Imp) -> Result<(), CryptoError> {
    register_as(info, imp, true)
}

/// Register a template instance built on `inners` (registered entries):
/// [`register`], then record the spawns so the instance is retired with
/// any of them.
fn register_instance(
    info: AlgInfo,
    imp: Imp,
    inners: Vec<TcbArc<Entry>>,
) -> Result<(), CryptoError> {
    let driver = info.driver.clone();
    let r = register_as(info, imp, true);
    if !matches!(r, Ok(()) | Err(CryptoError::SelfTest)) {
        return r;
    }
    {
        let algs = ALGS.lock();
        let mut spawns = SPAWNS.lock();
        // Records of instances removed some other way (`api::user`).
        spawns.retain(|(d, _)| {
            d.as_str() != driver.as_str()
                && algs.iter().any(|e| e.info.driver.as_str() == d.as_str())
        });
        spawns.push((
            TcbString::copy_from_str(&driver),
            inners.iter().cloned().collect(),
        ));
    }
    // An inner that left while the instance was being built.
    let gone: Vec<TcbArc<Entry>> = {
        let algs = ALGS.lock();
        inners
            .into_iter()
            .filter(|i| !algs.iter().any(|e| TcbArc::ptr_eq(e, i)))
            .collect()
    };
    if !gone.is_empty() {
        remove_spawns(gone);
    }
    r
}

/// Retire the instances built on implementations `fresh` displaces: the
/// same name and kind, another driver, a priority not above its own.
fn retire_displaced(fresh: &TcbArc<Entry>) {
    if SPAWNS.lock().is_empty() {
        return;
    }
    let victims: Vec<TcbArc<Entry>> = ALGS
        .lock()
        .iter()
        .filter(|q| {
            !TcbArc::ptr_eq(q, fresh)
                && q.info.kind == fresh.info.kind
                && q.info.name == fresh.info.name
                && q.info.driver != fresh.info.driver
                && q.info.priority <= fresh.info.priority
        })
        .cloned()
        .collect();
    if !victims.is_empty() {
        remove_spawns(victims);
    }
}

/// Unregister every tracked instance built on one of `victims`, then
/// those built on the instances removed, and so on
/// (`crypto_remove_spawns`). Handles already allocated keep working.
fn remove_spawns(mut victims: Vec<TcbArc<Entry>>) {
    while !victims.is_empty() {
        let doomed: TcbVec<TcbString> = {
            let mut spawns = SPAWNS.lock();
            let mut doomed = TcbVec::new();
            spawns.retain(|(driver, inners)| {
                let hit = inners
                    .iter()
                    .any(|i| victims.iter().any(|v| TcbArc::ptr_eq(i, v)));
                if hit {
                    doomed.push(driver.clone());
                }
                !hit
            });
            doomed
        };
        if doomed.is_empty() {
            return;
        }
        let removed: Vec<TcbArc<Entry>> = {
            let mut algs = ALGS.lock();
            let removed = algs
                .iter()
                .filter(|e| doomed.iter().any(|d| d.as_str() == e.info.driver.as_str()))
                .cloned()
                .collect();
            algs.retain(|e| !doomed.iter().any(|d| d.as_str() == e.info.driver.as_str()));
            removed
        };
        victims = removed;
    }
}

/// Remove the implementation registered as `driver`
/// (`crypto_unregister_alg`), and the template instances built on it.
/// Handles already allocated from it keep working with it; new lookups
/// no longer see it.
pub fn unregister(driver: &str) -> bool {
    let removed: Vec<TcbArc<Entry>> = {
        let mut algs = ALGS.lock();
        let removed = algs
            .iter()
            .filter(|e| e.info.driver == driver)
            .cloned()
            .collect();
        algs.retain(|e| e.info.driver != driver);
        removed
    };
    let found = !removed.is_empty();
    SPAWNS.lock().retain(|(d, _)| d.as_str() != driver);
    remove_spawns(removed);
    found
}

fn best(name: &str, kind: Kind) -> Option<TcbArc<Entry>> {
    ALGS.lock()
        .iter()
        .filter(|e| e.info.name == name && e.info.kind == kind && e.state == TestState::Passed)
        .max_by_key(|e| e.info.priority)
        .cloned()
}

fn registered_driver(driver: &str, kind: Kind) -> Option<TcbArc<Entry>> {
    ALGS.lock()
        .iter()
        .find(|e| e.info.driver == driver && e.info.kind == kind && e.state == TestState::Passed)
        .cloned()
}

/// The algorithm with this driver name. A template instance
/// (`hmac(md5-generic)`, `cbc(des-generic)`) that isn't registered is built
/// on this lookup.
fn by_driver(driver: &str, kind: Kind) -> Option<TcbArc<Entry>> {
    by_driver_but_hmac(driver, kind).or_else(|| {
        if kind != Kind::Hash {
            return None;
        }
        user::hmac_over_driver(driver);
        registered_driver(driver, kind)
    })
}

/// [`by_driver`] without building an `hmac()`. The hash inside one is looked
/// up here, so a name that nests them (`hmac(hmac(...))`) does not recurse.
fn by_driver_but_hmac(driver: &str, kind: Kind) -> Option<TcbArc<Entry>> {
    // What it builds is registered. See [`register_as`].
    let _shared = SharedAllocScope::enter();
    ensure_generic();
    let find = || registered_driver(driver, kind);
    find()
        .or_else(|| {
            let (info, imp) = generic::on_demand(driver, kind)?;
            if info.driver != driver {
                return None;
            }
            let _ = register(info, imp);
            find()
        })
        .or_else(|| {
            templates_sym::instantiate(driver, kind)?.ok()?;
            find()
        })
}

/// Resolve `name`, instantiating the `hmac(...)` template on a miss
/// (`crypto_larval_lookup` → `crypto_lookup_template`), the asymmetric
/// templates ([`asym_tmpl`]) over the current best inner, the network
/// templates ([`templates_net`]) and the block-cipher mode templates
/// ([`templates_sym`]).
fn lookup(name: &str, kind: Kind) -> Result<TcbArc<Entry>, CryptoError> {
    // What it builds is registered. See [`register_as`].
    let _shared = SharedAllocScope::enter();
    ensure_generic();
    asym_tmpl::instantiate(name, kind);
    if let Some(e) = best(name, kind) {
        return Ok(e);
    }
    if kind == Kind::Hash {
        if let Some(inner) = name.strip_prefix("hmac(").and_then(|s| s.strip_suffix(')')) {
            let base = best(inner, Kind::Hash).ok_or(CryptoError::NotFound)?;
            if !base.info.key_sizes.is_empty() {
                return Err(CryptoError::NotFound);
            }
            let Imp::Hash(h) = &base.imp else {
                return Err(CryptoError::NotFound);
            };
            let info = AlgInfo {
                name: String::from(name),
                driver: format!("hmac({})", base.info.driver),
                priority: base.info.priority,
                kind: Kind::Hash,
                block_size: base.info.block_size,
                out_size: base.info.out_size,
                iv_size: 0,
                key_sizes: Vec::new(),
                offload: base.info.offload,
            };
            let imp = Imp::Hash(Arc::new(generic::Hmac {
                inner: h.clone(),
                block: base.info.block_size,
            }));
            // A racing instantiation may have registered it first;
            // either way the lookup below finds a tested entry.
            let _ = register_instance(info, imp, alloc::vec![base.clone()]);
            return best(name, kind).ok_or(CryptoError::NotFound);
        }
    }
    // A driver name resolves too (`__crypto_alg_lookup` matches
    // `cra_driver_name` exactly): `crypto_alloc_rng("drbg_nopr_sha256")`.
    // Bound first so the registry lock is released before any on-demand
    // registration below takes it again.
    let by_driver = ALGS
        .lock()
        .iter()
        .find(|e| e.info.driver == name && e.info.kind == kind && e.state == TestState::Passed)
        .cloned();
    if let Some(e) = by_driver {
        return Ok(e);
    }
    // Generic algorithms registered (and self-tested) on first use,
    // as Linux loads a module from `crypto_larval_lookup`.
    if let Some((info, imp)) = generic::on_demand(name, kind) {
        let _ = register(info, imp);
        return best(name, kind).ok_or(CryptoError::NotFound);
    }
    // The network templates: authenc, authencesn, rfc3686, rfc7539esp,
    // seqiv, echainiv.
    if let Some(r) = templates_net::instantiate(name, kind) {
        return r.and_then(|()| best(name, kind).ok_or(CryptoError::NotFound));
    }
    // The block-cipher mode templates (`ecb(...)`, `cbc(...)`, `gcm(...)`,
    // …), by algorithm or driver name.
    if let Some(r) = templates_sym::instantiate(name, kind) {
        return r;
    }
    Err(CryptoError::NotFound)
}

fn check_key(info: &AlgInfo, key: &[u8]) -> Result<(), CryptoError> {
    // An AEAD declaring no lengths takes an encoded key its
    // implementation validates (an `authenc` key blob).
    let encoded = info.kind == Kind::Aead && info.key_sizes.is_empty();
    if encoded || info.key_sizes.contains(&key.len()) {
        Ok(())
    } else {
        Err(CryptoError::BadKey)
    }
}

/// HMAC keys may be any length: an empty `key_sizes` on a hash
/// named `hmac(...)` means "keyed, any length". `digest_null` too takes
/// (and ignores) a key of any length (Linux `null_hash_setkey`).
fn hash_keyed(info: &AlgInfo) -> bool {
    !info.key_sizes.is_empty() || info.name.starts_with("hmac(") || info.name == "digest_null"
}

/// A cipher whose only key length is 0 (`cipher_null`,
/// `ecb(cipher_null)`) needs no `setkey` (Linux sets
/// `CRYPTO_TFM_NEED_KEY` only when the maximum key size is not 0).
pub(crate) fn keyless(info: &AlgInfo) -> bool {
    info.key_sizes == [0]
}

/// A hash / MAC handle (`struct crypto_ahash`).
pub struct HashTfm {
    entry: TcbArc<Entry>,
    key: Option<Zeroizing<Vec<u8>>>,
}

impl core::fmt::Debug for HashTfm {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("HashTfm")
            .field("driver", &self.entry.info.driver)
            .field("keyed", &self.key.is_some())
            .finish()
    }
}

impl HashTfm {
    /// The selected implementation.
    pub fn info(&self) -> &AlgInfo {
        &self.entry.info
    }

    /// Digest size.
    pub fn digest_size(&self) -> usize {
        self.entry.info.out_size
    }

    /// Set the MAC key (`crypto_ahash_setkey`).
    pub fn setkey(&mut self, key: &[u8]) -> Result<(), CryptoError> {
        if !hash_keyed(&self.entry.info) {
            return Err(CryptoError::BadKey);
        }
        if !self.entry.info.key_sizes.is_empty() {
            check_key(&self.entry.info, key)?;
        }
        self.key = Some(Zeroizing::new(key.to_vec()));
        Ok(())
    }

    /// The key to digest under, empty for a hash without one;
    /// [`CryptoError::NoKey`] if it needs one (`CRYPTO_TFM_NEED_KEY`).
    fn digest_key(&self) -> Result<&[u8], CryptoError> {
        match (&self.key, hash_keyed(&self.entry.info)) {
            (Some(k), _) => Ok(&k[..]),
            (None, true) if !self.entry.info.key_sizes.contains(&0) => Err(CryptoError::NoKey),
            (None, _) => Ok(&[]),
        }
    }

    /// Digest `data` (`crypto_ahash_digest`).
    pub fn digest(&self, data: Vec<u8>) -> CryptoFuture {
        let key = match self.digest_key() {
            Ok(key) => key,
            Err(e) => return ready(Err(e)),
        };
        match &self.entry.imp {
            Imp::Hash(h) => h.digest(key, data),
            _ => ready(Err(CryptoError::NotFound)),
        }
    }

    /// [`HashTfm::digest`], polled to completion.
    pub fn digest_sync(&self, data: &[u8]) -> Result<Vec<u8>, CryptoError> {
        run_sync(self.digest(data.to_vec()))
    }
}

/// A symmetric cipher handle (`struct crypto_skcipher`).
pub struct SkcipherTfm {
    entry: TcbArc<Entry>,
    key: Option<Zeroizing<Vec<u8>>>,
}

impl core::fmt::Debug for SkcipherTfm {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("SkcipherTfm")
            .field("driver", &self.entry.info.driver)
            .field("keyed", &self.key.is_some())
            .finish()
    }
}

impl SkcipherTfm {
    /// The selected implementation.
    pub fn info(&self) -> &AlgInfo {
        &self.entry.info
    }

    /// `crypto_skcipher_setkey`.
    pub fn setkey(&mut self, key: &[u8]) -> Result<(), CryptoError> {
        check_key(&self.entry.info, key)?;
        self.key = Some(Zeroizing::new(key.to_vec()));
        Ok(())
    }

    fn key(&self) -> Option<&[u8]> {
        match &self.key {
            Some(k) => Some(k),
            None if keyless(&self.entry.info) => Some(&[]),
            None => None,
        }
    }

    fn crypt(&self, iv: &[u8], data: Vec<u8>, dir: Dir) -> CryptoFuture {
        let Some(key) = self.key() else {
            return ready(Err(CryptoError::NoKey));
        };
        if iv.len() != self.entry.info.iv_size {
            return ready(Err(CryptoError::BadIv));
        }
        match &self.entry.imp {
            Imp::Skcipher(s) => s.crypt(key, iv, data, dir),
            _ => ready(Err(CryptoError::NotFound)),
        }
    }

    /// `crypto_skcipher_encrypt`.
    pub fn encrypt(&self, iv: &[u8], data: Vec<u8>) -> CryptoFuture {
        self.crypt(iv, data, Dir::Encrypt)
    }

    /// `crypto_skcipher_decrypt`.
    pub fn decrypt(&self, iv: &[u8], data: Vec<u8>) -> CryptoFuture {
        self.crypt(iv, data, Dir::Decrypt)
    }

    /// Encrypt, polled to completion.
    pub fn encrypt_sync(&self, iv: &[u8], data: &[u8]) -> Result<Vec<u8>, CryptoError> {
        run_sync(self.encrypt(iv, data.to_vec()))
    }

    /// Decrypt, polled to completion.
    pub fn decrypt_sync(&self, iv: &[u8], data: &[u8]) -> Result<Vec<u8>, CryptoError> {
        run_sync(self.decrypt(iv, data.to_vec()))
    }

    /// Encrypt or decrypt `data` in place as data units of `unit` bytes,
    /// unit `i` under the IV at `ivs[i * iv_size..]`, completed before
    /// returning ([`SkcipherImpl::crypt_units`]; `ivs` is empty for a
    /// cipher without an IV). An implementation without a synchronous
    /// path gets one request per unit, each awaited in turn.
    pub fn crypt_units_sync(
        &self,
        ivs: &[u8],
        unit: usize,
        data: &mut [u8],
        dir: Dir,
    ) -> Result<(), CryptoError> {
        let Some(key) = self.key() else {
            return Err(CryptoError::NoKey);
        };
        if unit == 0 || data.len() % unit != 0 {
            return Err(CryptoError::BadLength);
        }
        let iv_size = self.entry.info.iv_size;
        if ivs.len() != (data.len() / unit) * iv_size {
            return Err(CryptoError::BadIv);
        }
        let Imp::Skcipher(s) = &self.entry.imp else {
            return Err(CryptoError::NotFound);
        };
        if let Some(done) = s.crypt_units(key, ivs, unit, data, dir) {
            return done;
        }
        for (index, chunk) in data.chunks_exact_mut(unit).enumerate() {
            let iv = &ivs[index * iv_size..(index + 1) * iv_size];
            let out = run_sync(s.crypt(key, iv, chunk.to_vec(), dir))?;
            if out.len() != chunk.len() {
                return Err(CryptoError::Hardware);
            }
            chunk.copy_from_slice(&out);
        }
        Ok(())
    }
}

/// A single-block cipher handle (`struct crypto_cipher`): the block
/// function, for callers that build their own mode (CMAC over TDEA,
/// key wrapping, a tweak). Synchronous.
pub struct CipherTfm {
    entry: TcbArc<Entry>,
    key: Option<Box<dyn CipherKey>>,
}

impl core::fmt::Debug for CipherTfm {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("CipherTfm")
            .field("driver", &self.entry.info.driver)
            .field("keyed", &self.key.is_some())
            .finish()
    }
}

impl CipherTfm {
    /// The selected implementation.
    pub fn info(&self) -> &AlgInfo {
        &self.entry.info
    }

    /// Block size (`crypto_cipher_blocksize`).
    pub fn block_size(&self) -> usize {
        self.entry.info.block_size
    }

    /// Expand `key` (`crypto_cipher_setkey`).
    pub fn setkey(&mut self, key: &[u8]) -> Result<(), CryptoError> {
        check_key(&self.entry.info, key)?;
        let Imp::Cipher(c) = &self.entry.imp else {
            return Err(CryptoError::NotFound);
        };
        self.key = Some(c.expand(key)?);
        Ok(())
    }

    fn apply(&self, blocks: &mut [u8], dir: Dir) -> Result<(), CryptoError> {
        let bs = self.entry.info.block_size.max(1);
        if blocks.len() % bs != 0 {
            return Err(CryptoError::BadLength);
        }
        if self.key.is_none() && keyless(&self.entry.info) {
            let Imp::Cipher(c) = &self.entry.imp else {
                return Err(CryptoError::NotFound);
            };
            let k = c.expand(&[])?;
            match dir {
                Dir::Encrypt => k.encrypt(blocks),
                Dir::Decrypt => k.decrypt(blocks),
            }
            return Ok(());
        }
        let k = self.key.as_ref().ok_or(CryptoError::NoKey)?;
        match dir {
            Dir::Encrypt => k.encrypt(blocks),
            Dir::Decrypt => k.decrypt(blocks),
        }
        Ok(())
    }

    /// Encrypt each block of `blocks` in place (`crypto_cipher_encrypt_one`
    /// per block); its length must be a multiple of the block size.
    pub fn encrypt_blocks(&self, blocks: &mut [u8]) -> Result<(), CryptoError> {
        self.apply(blocks, Dir::Encrypt)
    }

    /// Decrypt each block of `blocks` in place.
    pub fn decrypt_blocks(&self, blocks: &mut [u8]) -> Result<(), CryptoError> {
        self.apply(blocks, Dir::Decrypt)
    }
}

/// An AEAD handle (`struct crypto_aead`).
pub struct AeadTfm {
    entry: TcbArc<Entry>,
    key: Option<Zeroizing<Vec<u8>>>,
    tag_len: usize,
}

impl core::fmt::Debug for AeadTfm {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("AeadTfm")
            .field("driver", &self.entry.info.driver)
            .field("keyed", &self.key.is_some())
            .field("tag_len", &self.tag_len)
            .finish()
    }
}

impl AeadTfm {
    /// The selected implementation.
    pub fn info(&self) -> &AlgInfo {
        &self.entry.info
    }

    /// `crypto_aead_setkey`.
    pub fn setkey(&mut self, key: &[u8]) -> Result<(), CryptoError> {
        check_key(&self.entry.info, key)?;
        self.key = Some(Zeroizing::new(key.to_vec()));
        Ok(())
    }

    /// `crypto_aead_setauthsize`.
    pub fn set_tag_len(&mut self, tag_len: usize) -> Result<(), CryptoError> {
        match &self.entry.imp {
            Imp::Aead(a) if a.tag_ok(tag_len) => {
                self.tag_len = tag_len;
                Ok(())
            }
            _ => Err(CryptoError::BadLength),
        }
    }

    /// Current tag length.
    pub fn tag_len(&self) -> usize {
        self.tag_len
    }

    fn crypt(&self, nonce: &[u8], aad: Vec<u8>, data: Vec<u8>, dir: Dir) -> CryptoFuture {
        let Some(key) = &self.key else {
            return ready(Err(CryptoError::NoKey));
        };
        if nonce.len() != self.entry.info.iv_size {
            return ready(Err(CryptoError::BadIv));
        }
        if dir == Dir::Decrypt && data.len() < self.tag_len {
            return ready(Err(CryptoError::BadLength));
        }
        match &self.entry.imp {
            Imp::Aead(a) => a.crypt(key, nonce, aad, data, self.tag_len, dir),
            _ => ready(Err(CryptoError::NotFound)),
        }
    }

    /// Seal: ciphertext ‖ tag (`crypto_aead_encrypt`).
    pub fn seal(&self, nonce: &[u8], aad: Vec<u8>, plaintext: Vec<u8>) -> CryptoFuture {
        self.crypt(nonce, aad, plaintext, Dir::Encrypt)
    }

    /// Open ciphertext ‖ tag (`crypto_aead_decrypt`).
    pub fn open(&self, nonce: &[u8], aad: Vec<u8>, sealed: Vec<u8>) -> CryptoFuture {
        self.crypt(nonce, aad, sealed, Dir::Decrypt)
    }

    /// Seal, polled to completion.
    pub fn seal_sync(
        &self,
        nonce: &[u8],
        aad: &[u8],
        plaintext: &[u8],
    ) -> Result<Vec<u8>, CryptoError> {
        run_sync(self.seal(nonce, aad.to_vec(), plaintext.to_vec()))
    }

    /// Open, polled to completion.
    pub fn open_sync(
        &self,
        nonce: &[u8],
        aad: &[u8],
        sealed: &[u8],
    ) -> Result<Vec<u8>, CryptoError> {
        run_sync(self.open(nonce, aad.to_vec(), sealed.to_vec()))
    }
}

fn hash_tfm(e: TcbArc<Entry>) -> HashTfm {
    HashTfm {
        entry: e,
        key: None,
    }
}

fn aead_tfm(e: TcbArc<Entry>) -> AeadTfm {
    let tag_len = e.info.out_size;
    AeadTfm {
        entry: e,
        key: None,
        tag_len,
    }
}

/// Best tested hash / MAC named `name` (`crypto_alloc_ahash`).
pub fn alloc_hash(name: &str) -> Result<HashTfm, CryptoError> {
    lookup(name, Kind::Hash).map(hash_tfm)
}

/// The hash / MAC implementation registered as `driver`.
pub fn alloc_hash_driver(driver: &str) -> Result<HashTfm, CryptoError> {
    by_driver(driver, Kind::Hash)
        .map(hash_tfm)
        .ok_or(CryptoError::NotFound)
}

/// Best tested symmetric cipher named `name`
/// (`crypto_alloc_skcipher`).
pub fn alloc_skcipher(name: &str) -> Result<SkcipherTfm, CryptoError> {
    lookup(name, Kind::Skcipher).map(|entry| SkcipherTfm { entry, key: None })
}

/// The symmetric cipher implementation registered as `driver`.
pub fn alloc_skcipher_driver(driver: &str) -> Result<SkcipherTfm, CryptoError> {
    by_driver(driver, Kind::Skcipher)
        .map(|entry| SkcipherTfm { entry, key: None })
        .ok_or(CryptoError::NotFound)
}

/// Best tested single-block cipher named `name` (`crypto_alloc_cipher`).
pub fn alloc_cipher(name: &str) -> Result<CipherTfm, CryptoError> {
    lookup(name, Kind::Cipher).map(|entry| CipherTfm { entry, key: None })
}

/// The single-block cipher implementation registered as `driver`.
pub fn alloc_cipher_driver(driver: &str) -> Result<CipherTfm, CryptoError> {
    by_driver(driver, Kind::Cipher)
        .map(|entry| CipherTfm { entry, key: None })
        .ok_or(CryptoError::NotFound)
}

/// Best tested AEAD named `name` (`crypto_alloc_aead`); the tag
/// length starts at the algorithm's maximum.
pub fn alloc_aead(name: &str) -> Result<AeadTfm, CryptoError> {
    lookup(name, Kind::Aead).map(aead_tfm)
}

/// Best tested AEAD named `name` whose requests complete synchronously:
/// no offload engine (Linux `crypto_alloc_aead(name, 0,
/// CRYPTO_ALG_ASYNC)`, as `mac80211` allocates). For a caller that runs
/// each request to completion where it stands, such as a packet path
/// that cannot park a frame: its `*_sync` calls finish on the first
/// poll.
pub fn alloc_aead_sync(name: &str) -> Result<AeadTfm, CryptoError> {
    lookup(name, Kind::Aead)?;
    let found = ALGS
        .lock()
        .iter()
        .filter(|e| {
            e.info.name == name
                && e.info.kind == Kind::Aead
                && !e.info.offload
                && e.state == TestState::Passed
        })
        .max_by_key(|e| e.info.priority)
        .cloned();
    found.map(aead_tfm).ok_or(CryptoError::NotFound)
}

/// The AEAD implementation registered as `driver`.
pub fn alloc_aead_driver(driver: &str) -> Result<AeadTfm, CryptoError> {
    by_driver(driver, Kind::Aead)
        .map(aead_tfm)
        .ok_or(CryptoError::NotFound)
}

/// `len` fresh random bytes from the kernel entropy pool.
fn fresh(len: usize) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
    let mut v = Zeroizing::new(alloc::vec![0u8; len]);
    if len > 0 {
        crate::try_fill_random_bytes(&mut v).map_err(|_| CryptoError::Entropy)?;
    }
    Ok(v)
}

/// A signature handle (`struct crypto_sig`).
pub struct SigTfm {
    entry: TcbArc<Entry>,
    pk: Option<Vec<u8>>,
    sk: Option<Zeroizing<Vec<u8>>>,
}

impl core::fmt::Debug for SigTfm {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("SigTfm")
            .field("driver", &self.entry.info.driver)
            .field("public", &self.pk.is_some())
            .field("private", &self.sk.is_some())
            .finish()
    }
}

impl SigTfm {
    /// The selected implementation.
    pub fn info(&self) -> &AlgInfo {
        &self.entry.info
    }

    fn imp(&self) -> Result<&Arc<dyn SigImpl>, CryptoError> {
        match &self.entry.imp {
            Imp::Sig(s) => Ok(s),
            _ => Err(CryptoError::NotFound),
        }
    }

    /// `crypto_sig_set_pubkey`: verify-only from now on unless a
    /// private key is set too.
    pub fn set_pub_key(&mut self, pk: &[u8]) {
        self.pk = Some(pk.to_vec());
    }

    /// `crypto_sig_set_privkey`: also derives and sets the public key.
    pub fn set_priv_key(&mut self, sk: &[u8]) -> Result<(), CryptoError> {
        let pk = run_sync(self.imp()?.public_key(sk))?;
        self.sk = Some(Zeroizing::new(sk.to_vec()));
        self.pk = Some(pk);
        Ok(())
    }

    /// The current public key.
    pub fn public_key(&self) -> Option<&[u8]> {
        self.pk.as_deref()
    }

    /// Sign with explicit context and randomness (empty `rnd`: the
    /// deterministic variant).
    pub fn sign_with(&self, msg: Vec<u8>, ctx: &[u8], rnd: &[u8]) -> CryptoFuture {
        let Some(sk) = &self.sk else {
            return ready(Err(CryptoError::NoKey));
        };
        match self.imp() {
            Ok(s) => s.sign(sk, msg, ctx, rnd),
            Err(e) => ready(Err(e)),
        }
    }

    /// Sign `msg` (empty context), hedged with fresh randomness where
    /// the scheme takes it (`crypto_sig_sign`).
    pub fn sign(&self, msg: Vec<u8>) -> CryptoFuture {
        let n = match self.imp() {
            Ok(s) => s.rnd_len(),
            Err(e) => return ready(Err(e)),
        };
        match fresh(n) {
            Ok(rnd) => self.sign_with(msg, &[], &rnd),
            Err(e) => ready(Err(e)),
        }
    }

    /// Verify with an explicit context.
    pub fn verify_ctx(&self, msg: Vec<u8>, ctx: &[u8], sig: Vec<u8>) -> CryptoFuture {
        let Some(pk) = &self.pk else {
            return ready(Err(CryptoError::NoKey));
        };
        match self.imp() {
            Ok(s) => s.verify(pk, msg, ctx, sig),
            Err(e) => ready(Err(e)),
        }
    }

    /// `crypto_sig_verify`: `Ok` when `sig` verifies over `msg`.
    pub fn verify(&self, msg: Vec<u8>, sig: Vec<u8>) -> CryptoFuture {
        self.verify_ctx(msg, &[], sig)
    }

    /// [`SigTfm::sign`], polled to completion.
    pub fn sign_sync(&self, msg: &[u8]) -> Result<Vec<u8>, CryptoError> {
        run_sync(self.sign(msg.to_vec()))
    }

    /// [`SigTfm::verify`], polled to completion.
    pub fn verify_sync(&self, msg: &[u8], sig: &[u8]) -> Result<(), CryptoError> {
        run_sync(self.verify(msg.to_vec(), sig.to_vec())).map(|_| ())
    }
}

/// A key-agreement handle (`struct crypto_kpp`).
pub struct KppTfm {
    entry: TcbArc<Entry>,
    secret: Option<Zeroizing<Vec<u8>>>,
}

impl core::fmt::Debug for KppTfm {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("KppTfm")
            .field("driver", &self.entry.info.driver)
            .field("keyed", &self.secret.is_some())
            .finish()
    }
}

impl KppTfm {
    /// The selected implementation.
    pub fn info(&self) -> &AlgInfo {
        &self.entry.info
    }

    /// `crypto_kpp_set_secret`.
    pub fn set_secret(&mut self, secret: &[u8]) {
        self.secret = Some(Zeroizing::new(secret.to_vec()));
    }

    /// `crypto_kpp_generate_public_key`.
    pub fn public_key(&self) -> CryptoFuture {
        let Some(secret) = &self.secret else {
            return ready(Err(CryptoError::NoKey));
        };
        match &self.entry.imp {
            Imp::Kpp(k) => k.public_key(secret),
            _ => ready(Err(CryptoError::NotFound)),
        }
    }

    /// `crypto_kpp_compute_shared_secret`.
    pub fn shared_secret(&self, peer: Vec<u8>) -> CryptoFuture {
        let Some(secret) = &self.secret else {
            return ready(Err(CryptoError::NoKey));
        };
        match &self.entry.imp {
            Imp::Kpp(k) => k.shared_secret(secret, peer),
            _ => ready(Err(CryptoError::NotFound)),
        }
    }
}

/// A raw public-key encryption handle (`struct crypto_akcipher`).
pub struct AkcipherTfm {
    entry: TcbArc<Entry>,
    pk: Option<Vec<u8>>,
    sk: Option<Zeroizing<Vec<u8>>>,
}

impl core::fmt::Debug for AkcipherTfm {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("AkcipherTfm")
            .field("driver", &self.entry.info.driver)
            .field("public", &self.pk.is_some())
            .field("private", &self.sk.is_some())
            .finish()
    }
}

impl AkcipherTfm {
    /// The selected implementation.
    pub fn info(&self) -> &AlgInfo {
        &self.entry.info
    }

    /// `crypto_akcipher_set_pub_key`.
    pub fn set_pub_key(&mut self, pk: &[u8]) {
        self.pk = Some(pk.to_vec());
    }

    /// `crypto_akcipher_set_priv_key`.
    pub fn set_priv_key(&mut self, sk: &[u8]) {
        self.sk = Some(Zeroizing::new(sk.to_vec()));
    }

    /// `crypto_akcipher_encrypt`.
    pub fn encrypt(&self, data: Vec<u8>) -> CryptoFuture {
        let Some(pk) = &self.pk else {
            return ready(Err(CryptoError::NoKey));
        };
        match &self.entry.imp {
            Imp::Akcipher(a) => a.encrypt(pk, data),
            _ => ready(Err(CryptoError::NotFound)),
        }
    }

    /// `crypto_akcipher_decrypt`.
    pub fn decrypt(&self, data: Vec<u8>) -> CryptoFuture {
        let Some(sk) = &self.sk else {
            return ready(Err(CryptoError::NoKey));
        };
        match &self.entry.imp {
            Imp::Akcipher(a) => a.decrypt(sk, data),
            _ => ready(Err(CryptoError::NotFound)),
        }
    }
}

/// A DRBG handle (`struct crypto_rng`).
pub struct RngTfm {
    entry: TcbArc<Entry>,
    state: Option<Box<dyn RngState>>,
}

impl core::fmt::Debug for RngTfm {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("RngTfm")
            .field("driver", &self.entry.info.driver)
            .field("seeded", &self.state.is_some())
            .finish()
    }
}

impl RngTfm {
    /// The selected implementation.
    pub fn info(&self) -> &AlgInfo {
        &self.entry.info
    }

    /// `crypto_rng_reset`: instantiate from `seed` (entropy ‖ nonce),
    /// or from fresh kernel entropy when `seed` is empty.
    pub fn reset(&mut self, seed: &[u8], pers: &[u8]) -> Result<(), CryptoError> {
        let Imp::Rng(r) = &self.entry.imp else {
            return Err(CryptoError::NotFound);
        };
        self.state = Some(if seed.is_empty() {
            r.instantiate_fresh(self.entry.info.out_size.max(32), pers)?
        } else {
            r.instantiate(seed, pers)?
        });
        Ok(())
    }

    /// `crypto_rng_set_entropy`: put a running instance in test mode,
    /// its own reseeds taking `entropy` ([`RngState::set_entropy`]).
    pub fn set_entropy(&mut self, entropy: &[u8]) -> Result<(), CryptoError> {
        match &mut self.state {
            Some(st) => {
                st.set_entropy(entropy);
                Ok(())
            }
            None => Err(CryptoError::NoKey),
        }
    }

    /// Reseed a running instance.
    pub fn reseed(&mut self, entropy: &[u8], addtl: &[u8]) -> Result<(), CryptoError> {
        match &mut self.state {
            Some(st) => st.reseed(entropy, addtl),
            None => Err(CryptoError::NoKey),
        }
    }

    /// `crypto_rng_generate`: seeds itself from kernel entropy on
    /// first use.
    pub fn generate(&mut self, addtl: &[u8], out: &mut [u8]) -> Result<(), CryptoError> {
        if self.state.is_none() {
            self.reset(&[], &[])?;
        }
        match &mut self.state {
            Some(st) => st.generate(addtl, out),
            None => Err(CryptoError::NoKey),
        }
    }
}

/// A KEM handle.
pub struct KemTfm {
    entry: TcbArc<Entry>,
    dk: Option<Zeroizing<Vec<u8>>>,
}

impl core::fmt::Debug for KemTfm {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("KemTfm")
            .field("driver", &self.entry.info.driver)
            .field("keyed", &self.dk.is_some())
            .finish()
    }
}

impl KemTfm {
    /// The selected implementation.
    pub fn info(&self) -> &AlgInfo {
        &self.entry.info
    }

    fn imp(&self) -> Result<&Arc<dyn KemImpl>, CryptoError> {
        match &self.entry.imp {
            Imp::Kem(k) => Ok(k),
            _ => Err(CryptoError::NotFound),
        }
    }

    /// Object sizes.
    pub fn sizes(&self) -> Result<KemSizes, CryptoError> {
        Ok(self.imp()?.sizes())
    }

    /// The key pair `(ek, dk)` generated from `seed`, without keeping
    /// either (for a caller that stores the decapsulation key itself).
    pub fn keypair_from_seed(
        &self,
        seed: &[u8],
    ) -> Result<(Vec<u8>, Zeroizing<Vec<u8>>), CryptoError> {
        let k = self.imp()?;
        let sz = k.sizes();
        if seed.len() != sz.seed {
            return Err(CryptoError::BadKey);
        }
        let both = Zeroizing::new(run_sync(k.keygen(seed))?);
        if both.len() != sz.ek + sz.dk {
            return Err(CryptoError::Hardware);
        }
        Ok((
            both[..sz.ek].to_vec(),
            Zeroizing::new(both[sz.ek..].to_vec()),
        ))
    }

    /// Generate a key pair from `seed`, keep the decapsulation key and
    /// return the encapsulation key.
    pub fn keygen_from_seed(&mut self, seed: &[u8]) -> Result<Vec<u8>, CryptoError> {
        let (ek, dk) = self.keypair_from_seed(seed)?;
        self.dk = Some(dk);
        Ok(ek)
    }

    /// Generate a key pair from fresh entropy; returns the
    /// encapsulation key.
    pub fn keygen(&mut self) -> Result<Vec<u8>, CryptoError> {
        let seed = fresh(self.imp()?.sizes().seed)?;
        self.keygen_from_seed(&seed)
    }

    /// Use `dk` as the decapsulation key.
    pub fn set_decaps_key(&mut self, dk: &[u8]) -> Result<(), CryptoError> {
        if dk.len() != self.imp()?.sizes().dk {
            return Err(CryptoError::BadKey);
        }
        self.dk = Some(Zeroizing::new(dk.to_vec()));
        Ok(())
    }

    /// Encapsulate to `ek` with explicit randomness: `(ct, ss)`.
    pub fn encaps_with(
        &self,
        ek: &[u8],
        m: &[u8],
    ) -> Result<(Vec<u8>, Zeroizing<Vec<u8>>), CryptoError> {
        let k = self.imp()?;
        let sz = k.sizes();
        if m.len() != sz.m {
            return Err(CryptoError::BadLength);
        }
        let mut both = run_sync(k.encaps(ek, m))?;
        if both.len() != sz.ct + sz.ss {
            zeroize::Zeroize::zeroize(&mut both);
            return Err(CryptoError::Hardware);
        }
        let ss = Zeroizing::new(both[sz.ct..].to_vec());
        zeroize::Zeroize::zeroize(&mut both[sz.ct..]);
        both.truncate(sz.ct);
        Ok((both, ss))
    }

    /// Encapsulate to `ek` with fresh randomness: `(ct, ss)`.
    pub fn encaps(&self, ek: &[u8]) -> Result<(Vec<u8>, Zeroizing<Vec<u8>>), CryptoError> {
        let m = fresh(self.imp()?.sizes().m)?;
        self.encaps_with(ek, &m)
    }

    /// Decapsulate `ct` with the handle's decapsulation key.
    pub fn decaps(&self, ct: &[u8]) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
        let Some(dk) = &self.dk else {
            return Err(CryptoError::NoKey);
        };
        let k = self.imp()?;
        if ct.len() != k.sizes().ct {
            return Err(CryptoError::BadLength);
        }
        run_sync(k.decaps(dk, ct.to_vec())).map(Zeroizing::new)
    }
}

macro_rules! alloc_pair {
    ($(#[$doc:meta])* $by_name:ident, $(#[$doc2:meta])* $by_driver:ident, $kind:expr, $mk:expr, $tfm:ty) => {
        $(#[$doc])*
        pub fn $by_name(name: &str) -> Result<$tfm, CryptoError> {
            lookup(name, $kind).map($mk)
        }

        $(#[$doc2])*
        pub fn $by_driver(driver: &str) -> Result<$tfm, CryptoError> {
            by_driver(driver, $kind).map($mk).ok_or(CryptoError::NotFound)
        }
    };
}

alloc_pair!(
    /// Best tested signature scheme named `name` (`crypto_alloc_sig`).
    alloc_sig,
    /// The signature implementation registered as `driver`.
    alloc_sig_driver,
    Kind::Sig,
    |entry| SigTfm { entry, pk: None, sk: None },
    SigTfm
);
alloc_pair!(
    /// Best tested key-agreement primitive named `name`
    /// (`crypto_alloc_kpp`).
    alloc_kpp,
    /// The key-agreement implementation registered as `driver`.
    alloc_kpp_driver,
    Kind::Kpp,
    |entry| KppTfm { entry, secret: None },
    KppTfm
);
alloc_pair!(
    /// Best tested raw public-key cipher named `name`
    /// (`crypto_alloc_akcipher`).
    alloc_akcipher,
    /// The akcipher implementation registered as `driver`.
    alloc_akcipher_driver,
    Kind::Akcipher,
    |entry| AkcipherTfm { entry, pk: None, sk: None },
    AkcipherTfm
);
alloc_pair!(
    /// Best tested DRBG named `name` (`crypto_alloc_rng`; `"stdrng"`
    /// names the default DRBG).
    alloc_rng,
    /// The DRBG implementation registered as `driver`.
    alloc_rng_driver,
    Kind::Rng,
    |entry| RngTfm { entry, state: None },
    RngTfm
);
alloc_pair!(
    /// Best tested KEM named `name`.
    alloc_kem,
    /// The KEM implementation registered as `driver`.
    alloc_kem_driver,
    Kind::Kem,
    |entry| KemTfm { entry, dk: None },
    KemTfm
);

/// Cross-check the implementation registered as `driver` against the
/// generic implementation of its algorithm on `iters` pseudorandom
/// requests ([`testmgr::fuzz`]). `Ok(true)` when every request agreed;
/// [`CryptoError::NotFound`] when the driver or a generic counterpart
/// is missing. An `hmac(<hash>)` driver is compared with the template
/// over the generic `<hash>`.
pub fn fuzz_driver(driver: &str, iters: usize) -> Result<bool, CryptoError> {
    ensure_generic();
    let entry = ALGS
        .lock()
        .iter()
        .find(|e| e.info.driver == driver)
        .cloned()
        .ok_or(CryptoError::NotFound)?;
    let reference = generic_of(&entry.info.name, entry.info.kind).ok_or(CryptoError::NotFound)?;
    Ok(testmgr::fuzz(
        &entry.info,
        &entry.imp,
        &reference.imp,
        iters,
    ))
}

/// One `/proc/crypto` record.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AlgRecord {
    /// The implementation's description.
    pub info: AlgInfo,
    /// Self-test outcome.
    pub state: TestState,
    /// Whether lookups by name currently pick this one.
    pub selected: bool,
}

/// Every registered implementation (`/proc/crypto`), in
/// registration order.
pub fn list() -> Vec<AlgRecord> {
    ensure_generic();
    let all: Vec<TcbArc<Entry>> = ALGS.lock().iter().cloned().collect();
    all.iter()
        .map(|e| AlgRecord {
            info: e.info.clone(),
            state: e.state,
            selected: best(&e.info.name, e.info.kind).is_some_and(|b| TcbArc::ptr_eq(&b, e)),
        })
        .collect()
}

/// Spec §3.5 `hwaccel_status`: CPU crypto features present, and
/// the algorithm names currently served by something other than
/// the generic software set (name, driver).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HwAccelReport {
    /// CPU instruction support (`accel::Features::probe`).
    pub cpu: crate::accel::Features,
    /// `(algorithm, driver)` pairs selected above
    /// [`PRIORITY_GENERIC`].
    pub accelerated: Vec<(String, String)>,
}

/// What is actually accelerated right now.
pub fn hwaccel_status() -> HwAccelReport {
    let accelerated = list()
        .into_iter()
        // The DRBGs sit above the generic priority only to order
        // themselves under "stdrng" (Linux's priorities); they are
        // software and accelerate nothing.
        .filter(|r| r.selected && r.info.priority > PRIORITY_GENERIC && r.info.kind != Kind::Rng)
        .map(|r| (r.info.name, r.info.driver))
        .collect();
    HwAccelReport {
        cpu: crate::accel::Features::probe(),
        accelerated,
    }
}

#[cfg(feature = "kernel")]
#[path = "api_tests.rs"]
mod tests;
