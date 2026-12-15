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
//!   `crypto_lookup_template`).
//! - [`list`] is `/proc/crypto`; [`hwaccel_status`] is spec
//!   §3.5's report of what is accelerated.

pub mod generic;
pub mod testmgr;

use alloc::boxed::Box;
use alloc::format;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::future::Future;
use core::pin::Pin;
use core::task::{Context, Poll, Waker};

use narf_lib::sync::{IrqSafeSpinLock, Once};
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
    /// Digest size (hash) or maximum tag size (AEAD); 0 for
    /// skciphers.
    pub out_size: usize,
    /// IV / nonce size; 0 for hashes.
    pub iv_size: usize,
    /// Accepted key lengths. Empty for an unkeyed hash.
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

/// An implementation of one of the three kinds.
#[derive(Clone)]
pub enum Imp {
    /// Hash / MAC.
    Hash(Arc<dyn HashImpl>),
    /// Symmetric cipher.
    Skcipher(Arc<dyn SkcipherImpl>),
    /// AEAD.
    Aead(Arc<dyn AeadImpl>),
}

impl core::fmt::Debug for Imp {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match self {
            Imp::Hash(_) => "Imp::Hash",
            Imp::Skcipher(_) => "Imp::Skcipher",
            Imp::Aead(_) => "Imp::Aead",
        })
    }
}

impl Imp {
    fn kind(&self) -> Kind {
        match self {
            Imp::Hash(_) => Kind::Hash,
            Imp::Skcipher(_) => Kind::Skcipher,
            Imp::Aead(_) => Kind::Aead,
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
}

static ALGS: IrqSafeSpinLock<Vec<Arc<Entry>>> = IrqSafeSpinLock::new(Vec::new());
static GENERIC: Once = Once::new();

/// Register (and self-test) the generic software set the first
/// time anything looks an algorithm up, so every name with vectors
/// always has a tested fallback (Linux registers these from
/// `subsys_initcall`).
fn ensure_generic() {
    GENERIC.call_once(|| {
        let _ = generic::register_all();
    });
}

/// Register an implementation (`crypto_register_alg`): refuses a
/// taken driver name, a kind that disagrees with `info.kind`, or a
/// name with no self-test vectors; runs the vectors, then adds the
/// entry either way, returning [`CryptoError::SelfTest`] if it
/// failed (it is kept, marked failed, never selected).
pub fn register(info: AlgInfo, imp: Imp) -> Result<(), CryptoError> {
    if imp.kind() != info.kind || !testmgr::has_vectors(&info.name) {
        return Err(CryptoError::Duplicate);
    }
    if ALGS.lock().iter().any(|e| e.info.driver == info.driver) {
        return Err(CryptoError::Duplicate);
    }
    let state = if testmgr::run(&info, &imp) {
        TestState::Passed
    } else {
        TestState::Failed
    };
    let mut algs = ALGS.lock();
    if algs.iter().any(|e| e.info.driver == info.driver) {
        return Err(CryptoError::Duplicate);
    }
    algs.push(Arc::new(Entry { info, imp, state }));
    if state == TestState::Failed {
        Err(CryptoError::SelfTest)
    } else {
        Ok(())
    }
}

/// Remove the implementation registered as `driver`
/// (`crypto_unregister_alg`). Handles already allocated from it
/// keep working with it; new lookups no longer see it.
pub fn unregister(driver: &str) -> bool {
    let mut algs = ALGS.lock();
    let before = algs.len();
    algs.retain(|e| e.info.driver != driver);
    before != algs.len()
}

fn best(name: &str, kind: Kind) -> Option<Arc<Entry>> {
    ALGS.lock()
        .iter()
        .filter(|e| e.info.name == name && e.info.kind == kind && e.state == TestState::Passed)
        .max_by_key(|e| e.info.priority)
        .cloned()
}

fn by_driver(driver: &str, kind: Kind) -> Option<Arc<Entry>> {
    ensure_generic();
    ALGS.lock()
        .iter()
        .find(|e| e.info.driver == driver && e.info.kind == kind && e.state == TestState::Passed)
        .cloned()
}

/// Resolve `name`, instantiating the `hmac(...)` template on a miss
/// (`crypto_larval_lookup` → `crypto_lookup_template`).
fn lookup(name: &str, kind: Kind) -> Result<Arc<Entry>, CryptoError> {
    ensure_generic();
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
            let _ = register(info, imp);
            return best(name, kind).ok_or(CryptoError::NotFound);
        }
    }
    Err(CryptoError::NotFound)
}

fn check_key(info: &AlgInfo, key: &[u8]) -> Result<(), CryptoError> {
    if info.key_sizes.contains(&key.len()) {
        Ok(())
    } else {
        Err(CryptoError::BadKey)
    }
}

/// HMAC keys may be any length: an empty `key_sizes` on a hash
/// named `hmac(...)` means "keyed, any length".
fn hash_keyed(info: &AlgInfo) -> bool {
    !info.key_sizes.is_empty() || info.name.starts_with("hmac(")
}

/// A hash / MAC handle (`struct crypto_ahash`).
pub struct HashTfm {
    entry: Arc<Entry>,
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

    /// Digest `data` (`crypto_ahash_digest`).
    pub fn digest(&self, data: Vec<u8>) -> CryptoFuture {
        let key: &[u8] = match (&self.key, hash_keyed(&self.entry.info)) {
            (Some(k), _) => k,
            (None, false) => &[],
            (None, true) => return ready(Err(CryptoError::NoKey)),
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
    entry: Arc<Entry>,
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

    fn crypt(&self, iv: &[u8], data: Vec<u8>, dir: Dir) -> CryptoFuture {
        let Some(key) = &self.key else {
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
}

/// An AEAD handle (`struct crypto_aead`).
pub struct AeadTfm {
    entry: Arc<Entry>,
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

fn hash_tfm(e: Arc<Entry>) -> HashTfm {
    HashTfm {
        entry: e,
        key: None,
    }
}

fn aead_tfm(e: Arc<Entry>) -> AeadTfm {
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

/// Best tested AEAD named `name` (`crypto_alloc_aead`); the tag
/// length starts at the algorithm's maximum.
pub fn alloc_aead(name: &str) -> Result<AeadTfm, CryptoError> {
    lookup(name, Kind::Aead).map(aead_tfm)
}

/// The AEAD implementation registered as `driver`.
pub fn alloc_aead_driver(driver: &str) -> Result<AeadTfm, CryptoError> {
    by_driver(driver, Kind::Aead)
        .map(aead_tfm)
        .ok_or(CryptoError::NotFound)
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
    let all: Vec<Arc<Entry>> = ALGS.lock().clone();
    all.iter()
        .map(|e| AlgRecord {
            info: e.info.clone(),
            state: e.state,
            selected: best(&e.info.name, e.info.kind).is_some_and(|b| Arc::ptr_eq(&b, e)),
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
        .filter(|r| r.selected && r.info.priority > PRIORITY_GENERIC)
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
