// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// NARF references: modules/src/kabi_accel.rs, modules/src/kabi_gpu.rs,
// crypto/src/api/mod.rs, crypto/src/hwrng.rs.
// Related Linux source (v7.3-rc4): crypto/algapi.c (crypto_register_alg,
// crypto_unregister_alg), drivers/char/hw_random/core.c (hwrng_register,
// hwrng_unregister).
// Linux kernel credits: see LICENSES.md.

//! Crypto API algorithms and hwrng sources provided by loadable
//! modules — the module side of Linux's `crypto_register_*` /
//! `hwrng_register` for drivers built as `m`.
//!
//! The boundary is plain data plus one C-ABI callback per
//! registration, so nothing of `narf_crypto`'s Rust types crosses it:
//!
//! - an algorithm is described by an [`AlgDesc`] and served by
//!   `extern "C" fn(cookie, op, req, req_len, reply, reply_cap,
//!   out_len) -> i32` ([`AlgCallback`]); the kernel wraps it in a
//!   `HashImpl` / `SkcipherImpl` / `AeadImpl` and registers that with
//!   the crypto API at the priority the module asked for, behind the
//!   same known-answer self-test and differential fuzz as a built-in
//!   driver;
//! - an entropy source is a name, a quality and
//!   `extern "C" fn(cookie, buf, len, wait) -> i64` ([`RngCallback`]),
//!   wrapped as a `narf_crypto::hwrng::HwRng`.
//!
//! Requests are synchronous across the boundary (version 1): the
//! callback fills the reply before it returns, and the request future
//! the API hands out is already complete. A module that drives
//! interrupt-completed hardware waits inside the callback.
//!
//! The kernel never calls a module from inside one of the module's
//! own export calls. Registering an algorithm therefore only queues
//! it; the self-test and registration run from a kernel task after
//! the export returns, and [`alg_state`] reports the outcome. An
//! entropy read that would land inside the owner's own export call
//! returns no data instead.
//!
//! Every callback runs through `call_in_module_context`: in the
//! module's isolation domain, pinned against unload, and refused once
//! the module is going away. Unregistering (or the module unloading)
//! removes the algorithm from the API and marks the adapter dead, so a
//! transform still held by a user fails with `NotFound` instead of
//! calling into freed module text.

use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicI32, AtomicU64, Ordering};

use narf_crypto::api::{
    self as capi, AeadImpl, AlgInfo, CryptoError, CryptoFuture, Dir, HashImpl, Imp, Kind,
    SkcipherImpl,
};
use narf_crypto::hwrng::{self, HwRng, HwRngError};
use narf_lib::sync::IrqSafeSpinLock;
use zeroize::Zeroize;

/// ABI version a module passes to every registration.
pub const VERSION: u32 = 1;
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

/// Callback op: digest `data` under `key` (empty for unkeyed hashes).
pub const OP_DIGEST: u32 = 1;
/// Callback op: encrypt (skcipher) or seal (AEAD: reply is
/// ciphertext ‖ tag of `tag_len` bytes).
pub const OP_ENCRYPT: u32 = 2;
/// Callback op: decrypt (skcipher) or open (AEAD: `data` is
/// ciphertext ‖ tag; return [`EBADMSG`] on a tag mismatch).
pub const OP_DECRYPT: u32 = 3;

/// Callback result: bad length (`CryptoError::BadLength`).
pub const EINVAL: i32 = -22;
/// Callback result: authentication failed (`CryptoError::Auth`).
pub const EBADMSG: i32 = -74;
/// Callback result: key refused (`CryptoError::BadKey`).
pub const EKEYREJECTED: i32 = -129;
/// Callback result: IV refused (`CryptoError::BadIv`).
pub const EDOM: i32 = -33;
const ENODEV: i32 = -19;
const EEXIST: i32 = -17;
const EPERM: i32 = -1;
const ENOENT: i32 = -2;
const EAGAIN: i32 = -11;
const ELIBBAD: i32 = -80;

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

/// Where a queued registration stands ([`alg_state`]).
const STATE_PENDING: i32 = 0;
const STATE_LIVE: i32 = 1;

struct Alg {
    owner: u64,
    handle: u64,
    driver: String,
    kind: Kind,
    /// [`STATE_PENDING`], [`STATE_LIVE`], or a negative errno.
    state: Arc<AtomicI32>,
    live: Arc<AtomicBool>,
    /// Built at registration, consumed by [`flush_pending`].
    pending: Option<(AlgInfo, Imp)>,
}

struct Rng {
    owner: u64,
    name: String,
    live: Arc<AtomicBool>,
}

static ALGS: IrqSafeSpinLock<Vec<Alg>> = IrqSafeSpinLock::new(Vec::new());
static RNGS: IrqSafeSpinLock<Vec<Rng>> = IrqSafeSpinLock::new(Vec::new());
static NEXT_HANDLE: AtomicU64 = AtomicU64::new(1);
static FLUSH_QUEUED: AtomicBool = AtomicBool::new(false);

/// `callback` lies in `owner`'s module image. Kernel-owned
/// registrations (tests) are trusted.
fn callback_ok(owner: u64, callback: usize) -> bool {
    if callback == 0 {
        return false;
    }
    if owner == crate::symbols::KERNEL_MODULE_ID.0 {
        return true;
    }
    crate::registry::lookup_by_id(crate::symbols::ModuleId(owner)).is_some_and(|module| {
        module.image.lock().as_ref().is_some_and(|image| {
            (callback as u64)
                .checked_sub(image.base)
                .is_some_and(|offset| offset < image.len() as u64)
        })
    })
}

fn name_of(raw: &[u8]) -> Option<String> {
    let end = raw.iter().position(|&b| b == 0).unwrap_or(raw.len());
    let s = core::str::from_utf8(&raw[..end]).ok()?;
    (!s.is_empty() && s.bytes().all(|b| b.is_ascii_graphic())).then(|| String::from(s))
}

fn map_rc(rc: i32) -> CryptoError {
    match rc {
        EINVAL => CryptoError::BadLength,
        EBADMSG => CryptoError::Auth,
        EKEYREJECTED => CryptoError::BadKey,
        EDOM => CryptoError::BadIv,
        ENODEV => CryptoError::NotFound,
        _ => CryptoError::Hardware,
    }
}

/// The kernel side of one module algorithm.
struct ModAlg {
    owner: u64,
    callback: usize,
    cookie: u64,
    live: Arc<AtomicBool>,
    out_size: usize,
    tag_mask: u32,
}

impl ModAlg {
    fn call(
        &self,
        op: u32,
        hdr: ReqHeader,
        parts: &[&[u8]],
        reply_cap: usize,
    ) -> Result<Vec<u8>, CryptoError> {
        if !self.live.load(Ordering::Acquire) {
            return Err(CryptoError::NotFound);
        }
        if crate::symbols::current_execution_id().0 == self.owner
            && self.owner != crate::symbols::KERNEL_MODULE_ID.0
        {
            // Inside the owner's own export call.
            return Err(CryptoError::Hardware);
        }
        let mut req =
            Vec::with_capacity(REQ_HEADER_LEN + parts.iter().map(|p| p.len()).sum::<usize>());
        for w in [
            hdr.key_len,
            hdr.iv_len,
            hdr.aad_len,
            hdr.data_len,
            hdr.tag_len,
            hdr.reserved,
        ] {
            req.extend_from_slice(&w.to_ne_bytes());
        }
        for p in parts {
            req.extend_from_slice(p);
        }
        let mut reply = vec![0u8; reply_cap];
        let mut out_len = 0usize;
        // SAFETY: `callback_ok` placed the address in the owner's
        // image at registration and the registration promised this
        // signature; `call_in_module_context` refuses once the module
        // is no longer Live, so the text is mapped for the call.
        let cb: AlgCallback = unsafe { core::mem::transmute::<usize, AlgCallback>(self.callback) };
        let (cookie, req_ptr, req_len) = (self.cookie, req.as_ptr(), req.len());
        let (reply_ptr, out_ptr) = (reply.as_mut_ptr(), &mut out_len as *mut usize);
        let rc = crate::call_in_module_context(self.owner, || {
            cb(cookie, op, req_ptr, req_len, reply_ptr, reply_cap, out_ptr)
        });
        // The request carried the key.
        req.zeroize();
        if rc != 0 {
            reply.zeroize();
            return Err(map_rc(rc));
        }
        if out_len > reply_cap {
            reply.zeroize();
            return Err(CryptoError::Hardware);
        }
        reply.truncate(out_len);
        Ok(reply)
    }

    fn sym(
        &self,
        key: &[u8],
        iv: &[u8],
        aad: &[u8],
        data: &[u8],
        tag: usize,
        dir: Dir,
    ) -> CryptoFuture {
        let hdr = ReqHeader {
            key_len: key.len() as u32,
            iv_len: iv.len() as u32,
            aad_len: aad.len() as u32,
            data_len: data.len() as u32,
            tag_len: tag as u32,
            reserved: 0,
        };
        let op = match dir {
            Dir::Encrypt => OP_ENCRYPT,
            Dir::Decrypt => OP_DECRYPT,
        };
        capi::ready(self.call(op, hdr, &[key, iv, aad, data], data.len() + tag))
    }
}

impl HashImpl for ModAlg {
    fn digest(&self, key: &[u8], data: Vec<u8>) -> CryptoFuture {
        let hdr = ReqHeader {
            key_len: key.len() as u32,
            data_len: data.len() as u32,
            ..ReqHeader::default()
        };
        let r = self
            .call(OP_DIGEST, hdr, &[key, &data], self.out_size)
            .and_then(|d| {
                if d.len() == self.out_size {
                    Ok(d)
                } else {
                    Err(CryptoError::Hardware)
                }
            });
        capi::ready(r)
    }
}

impl SkcipherImpl for ModAlg {
    fn crypt(&self, key: &[u8], iv: &[u8], data: Vec<u8>, dir: Dir) -> CryptoFuture {
        self.sym(key, iv, &[], &data, 0, dir)
    }
}

impl AeadImpl for ModAlg {
    fn crypt(
        &self,
        key: &[u8],
        nonce: &[u8],
        aad: Vec<u8>,
        data: Vec<u8>,
        tag_len: usize,
        dir: Dir,
    ) -> CryptoFuture {
        if !self.tag_ok(tag_len) {
            return capi::ready(Err(CryptoError::BadLength));
        }
        self.sym(key, nonce, &aad, &data, tag_len, dir)
    }

    fn tag_ok(&self, tag_len: usize) -> bool {
        tag_len < 32 && self.tag_mask & (1 << tag_len) != 0
    }
}

/// Queue `owner`'s algorithm `desc` served by `callback(cookie, ..)`;
/// returns its handle. The self-test and registration run later,
/// from a kernel task ([`flush_pending`]).
pub fn register_alg(owner: u64, desc: &AlgDesc, callback: usize, cookie: u64) -> Result<u64, i32> {
    if !callback_ok(owner, callback) {
        return Err(EINVAL);
    }
    let (Some(name), Some(driver)) = (name_of(&desc.name), name_of(&desc.driver)) else {
        return Err(EINVAL);
    };
    let kind = match desc.kind {
        KIND_HASH => Kind::Hash,
        KIND_SKCIPHER => Kind::Skcipher,
        KIND_AEAD => Kind::Aead,
        _ => return Err(EINVAL),
    };
    let n_keys = desc.n_key_sizes as usize;
    if n_keys > MAX_KEY_SIZES
        || (kind == Kind::Hash && desc.out_size == 0)
        || (kind == Kind::Aead && desc.tag_mask == 0)
    {
        return Err(EINVAL);
    }
    let info = AlgInfo {
        name,
        driver: driver.clone(),
        priority: desc.priority,
        kind,
        block_size: desc.block_size as usize,
        out_size: desc.out_size as usize,
        iv_size: desc.iv_size as usize,
        key_sizes: desc.key_sizes[..n_keys]
            .iter()
            .map(|&k| k as usize)
            .collect(),
        offload: true,
    };
    let live = Arc::new(AtomicBool::new(true));
    let adapter = Arc::new(ModAlg {
        owner,
        callback,
        cookie,
        live: live.clone(),
        out_size: desc.out_size as usize,
        tag_mask: desc.tag_mask,
    });
    let imp = match kind {
        Kind::Hash => Imp::Hash(adapter),
        Kind::Skcipher => Imp::Skcipher(adapter),
        _ => Imp::Aead(adapter),
    };
    let handle = NEXT_HANDLE.fetch_add(1, Ordering::Relaxed);
    {
        let mut algs = ALGS.lock();
        if algs.iter().any(|a| a.driver == driver) {
            return Err(EEXIST);
        }
        algs.push(Alg {
            owner,
            handle,
            driver,
            kind,
            state: Arc::new(AtomicI32::new(STATE_PENDING)),
            live,
            pending: Some((info, imp)),
        });
    }
    kick();
    Ok(handle)
}

/// Start the registration task unless one is already queued.
fn kick() {
    if !FLUSH_QUEUED.swap(true, Ordering::AcqRel) {
        narf_scheduler::spawn(flush_task());
    }
}

async fn flush_task() {
    // A module registering from its init is not Live until init
    // returns, and its callbacks are refused until then.
    let mut waited_ms = 0;
    while flush_pending() && waited_ms < FLUSH_WAIT_MS {
        narf_time::sleep_ms(1).await;
        waited_ms += 1;
    }
    FLUSH_QUEUED.store(false, Ordering::Release);
    // Anything queued while the flag was still set, or still waiting
    // for its owner, gets another task.
    if flush_pending() {
        kick();
    }
}

/// How long the registration task waits for a loading owner.
const FLUSH_WAIT_MS: u32 = 60_000;

/// `Some(true)` when `owner`'s callbacks can run, `Some(false)` while
/// it is still loading, `None` once it is gone or going.
fn owner_ready(owner: u64) -> Option<bool> {
    if owner == crate::symbols::KERNEL_MODULE_ID.0 {
        return Some(true);
    }
    let module = crate::registry::lookup_by_id(crate::symbols::ModuleId(owner))?;
    let state = *module.state.lock();
    match state {
        crate::lifecycle::ModuleState::Live => Some(true),
        crate::lifecycle::ModuleState::Loading => Some(false),
        _ => None,
    }
}

/// Register every queued algorithm whose owner is Live with the
/// crypto API (self-test, fuzz, then live or refused). Returns whether
/// some still wait for their owner to finish loading. Runs from the
/// task [`register_alg`] spawns; tests call it directly.
pub fn flush_pending() -> bool {
    let mut waiting = false;
    let mut skip: Vec<u64> = Vec::new();
    loop {
        let next = {
            let algs = ALGS.lock();
            algs.iter()
                .filter(|a| a.pending.is_some() && !skip.contains(&a.handle))
                .map(|a| (a.handle, a.owner))
                .next()
        };
        let Some((handle, owner)) = next else {
            return waiting;
        };
        match owner_ready(owner) {
            Some(true) => {}
            Some(false) => {
                waiting = true;
                skip.push(handle);
                continue;
            }
            // Going away: retire_owner drops the entry.
            None => {
                skip.push(handle);
                continue;
            }
        }
        let next = {
            let mut algs = ALGS.lock();
            algs.iter_mut().find(|a| a.handle == handle).and_then(|a| {
                a.pending
                    .take()
                    .map(|p| (p, a.state.clone(), a.live.clone()))
            })
        };
        let Some(((info, imp), state, live)) = next else {
            continue;
        };
        if !live.load(Ordering::Acquire) {
            continue;
        }
        let driver = info.driver.clone();
        let rc = match capi::register(info, imp) {
            Ok(()) => STATE_LIVE,
            Err(CryptoError::SelfTest) => ELIBBAD,
            Err(_) => EEXIST,
        };
        // Unregistered while the self-test ran: take it back out.
        if !live.load(Ordering::Acquire) && rc == STATE_LIVE {
            capi::unregister(&driver);
        }
        state.store(rc, Ordering::Release);
    }
}

/// Registration outcome of `handle`: 0 queued, 1 live, `-ELIBBAD`
/// failed its self-test (kept by the API, never selected), `-EEXIST`
/// refused (driver name taken, or no reference vectors for the name),
/// `-ENOENT` unknown handle.
pub fn alg_state(owner: u64, handle: u64) -> i32 {
    ALGS.lock()
        .iter()
        .find(|a| a.handle == handle && a.owner == owner)
        .map_or(ENOENT, |a| a.state.load(Ordering::Acquire))
}

fn drop_alg(a: &Alg) {
    a.live.store(false, Ordering::Release);
    if a.kind == Kind::Hash {
        capi::unregister(&alloc::format!("hmac({})", a.driver));
    }
    capi::unregister(&a.driver);
}

/// Remove `owner`'s algorithm `handle` (Linux
/// `crypto_unregister_alg`).
pub fn unregister_alg(owner: u64, handle: u64) -> i32 {
    let a = {
        let mut algs = ALGS.lock();
        let Some(i) = algs.iter().position(|a| a.handle == handle) else {
            return ENOENT;
        };
        if algs[i].owner != owner {
            return EPERM;
        }
        algs.remove(i)
    };
    drop_alg(&a);
    0
}

/// The kernel side of one module entropy source.
struct ModRng {
    owner: u64,
    callback: usize,
    cookie: u64,
    live: Arc<AtomicBool>,
}

impl HwRng for ModRng {
    fn read(&self, buf: &mut [u8], wait: bool) -> Result<usize, HwRngError> {
        if !self.live.load(Ordering::Acquire) {
            return Err(HwRngError::NoDevice);
        }
        if crate::symbols::current_execution_id().0 == self.owner
            && self.owner != crate::symbols::KERNEL_MODULE_ID.0
        {
            return Ok(0);
        }
        let len = buf.len().min(i32::MAX as usize);
        // SAFETY: as for `ModAlg::call`: validated module text with
        // the `RngCallback` signature, entered only while Live.
        let cb: RngCallback = unsafe { core::mem::transmute::<usize, RngCallback>(self.callback) };
        let (cookie, ptr) = (self.cookie, buf.as_mut_ptr());
        let rc = crate::call_in_module_context(self.owner, || {
            cb(cookie, ptr, len, u32::from(wait)).clamp(i64::from(i32::MIN), len as i64) as i32
        });
        match rc {
            n if n >= 0 => Ok(n as usize),
            // -ENODEV also comes from the call gate while the owner
            // is still loading; once it is gone `live` is false.
            EAGAIN | ENODEV => Ok(0),
            _ => Err(HwRngError::Io),
        }
    }
}

fn rng_err(e: HwRngError) -> i32 {
    -e.errno()
}

/// Register `owner`'s entropy source `name` (Linux `hwrng_register`;
/// `quality` 0 takes the default).
pub fn register_hwrng(owner: u64, name: &str, quality: u16, callback: usize, cookie: u64) -> i32 {
    if !callback_ok(owner, callback) || name.is_empty() {
        return EINVAL;
    }
    let live = Arc::new(AtomicBool::new(true));
    let rng = Arc::new(ModRng {
        owner,
        callback,
        cookie,
        live: live.clone(),
    });
    if let Err(e) = hwrng::register(name, quality, rng) {
        return rng_err(e);
    }
    RNGS.lock().push(Rng {
        owner,
        name: String::from(name),
        live,
    });
    0
}

/// Remove `owner`'s entropy source `name`.
pub fn unregister_hwrng(owner: u64, name: &str) -> i32 {
    let r = {
        let mut rngs = RNGS.lock();
        let Some(i) = rngs.iter().position(|r| r.name == name) else {
            return ENOENT;
        };
        if rngs[i].owner != owner {
            return EPERM;
        }
        rngs.remove(i)
    };
    r.live.store(false, Ordering::Release);
    hwrng::unregister(&r.name);
    0
}

/// Drop everything `owner` registered (module unload or failed init).
pub fn retire_owner(owner: u64) {
    let algs: Vec<Alg> = {
        let mut all = ALGS.lock();
        let (mine, rest) = core::mem::take(&mut *all)
            .into_iter()
            .partition(|a| a.owner == owner);
        *all = rest;
        mine
    };
    for a in &algs {
        drop_alg(a);
    }
    let rngs: Vec<Rng> = {
        let mut all = RNGS.lock();
        let (mine, rest) = core::mem::take(&mut *all)
            .into_iter()
            .partition(|r| r.owner == owner);
        *all = rest;
        mine
    };
    for r in &rngs {
        r.live.store(false, Ordering::Release);
        hwrng::unregister(&r.name);
    }
}

#[path = "kabi_crypto_tests.rs"]
mod tests;
