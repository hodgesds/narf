// SPDX-License-Identifier: GPL-2.0-or-later AND (GPL-2.0-or-later WITH Linux-syscall-note)
// SPDX-FileCopyrightText: NARF contributors
// Copyright (c) 2010 Herbert Xu <herbert@gondor.apana.org.au>
// Copyright (C) 2014 Stephan Mueller <smueller@chronox.de>
// Linux sources for portions of this file:
// - include/uapi/linux/if_alg.h (GPL-2.0+ WITH Linux-syscall-note)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.3-rc4/include/uapi/linux/if_alg.h
//   Original authors: Herbert Xu
//   (the struct sockaddr_alg / struct af_alg_iv layouts and the ALG_SET_* /
//   ALG_OP_* values)
// - crypto/algif_hash.c, crypto/algif_skcipher.c (GPL-2.0-or-later)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.3-rc4/crypto/algif_hash.c
//   and https://github.com/torvalds/linux/blob/v7.3-rc4/crypto/algif_skcipher.c
//   Original authors: Herbert Xu
//   (the hash and skcipher af_alg_restrict allowlists)
// - crypto/algif_aead.c (GPL-2.0-or-later)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.3-rc4/crypto/algif_aead.c
//   Original authors: Stephan Mueller
//   (the aead af_alg_restrict allowlist)
// - crypto/algif_rng.c (BSD-style three-clause notice, or GPL-2.0, at the
//   recipient's choice; used here under the GPL)
//   https://github.com/torvalds/linux/blob/v7.3-rc4/crypto/algif_rng.c
//   Original authors: Stephan Mueller
//   (the 128-byte MAXSIZE request limit)
// Interface constants also from include/linux/socket.h (AF_ALG, SOL_ALG,
// MSG_MORE; GPL-2.0) and include/linux/crypto.h
// (CRYPTO_ALG_KERN_DRIVER_ONLY; GPL-2.0-or-later, James Morris,
// David S. Miller, Herbert Xu).
// Related Linux source (v7.3-rc4): crypto/af_alg.c, crypto/algif_hash.c,
// crypto/algif_skcipher.c, crypto/algif_aead.c, crypto/algif_rng.c,
// include/uapi/linux/if_alg.h, include/crypto/if_alg.h,
// Documentation/crypto/userspace-if.rst.
// Modified for NARF. Attribution updated 2026-12-15.
// Linux kernel credits: see LICENSES.md.

//! `AF_ALG`: the crypto API as a socket family.
//!
//! A `socket(AF_ALG, SOCK_SEQPACKET, 0)` is bound to an algorithm with a
//! `sockaddr_alg` naming a type (`"hash"`, `"skcipher"`, `"aead"`,
//! `"rng"`) and an algorithm or driver name, which resolves through
//! [`narf_crypto::api`] like any in-kernel allocation (templates such as
//! `hmac(sha256)` instantiate on demand). Keys and other per-transform
//! settings are `setsockopt(SOL_ALG, …)` on that bound socket; `accept`
//! then returns an operation socket that carries data: `sendmsg` queues
//! input (with `ALG_SET_OP` / `ALG_SET_IV` / `ALG_SET_AEAD_ASSOCLEN`
//! control messages for the ciphers), `recvmsg` returns the result.
//!
//! The semantics, error codes included, are Linux's:
//!
//! - `hash`: `MSG_MORE` keeps a digest open across sends; a send without
//!   it finishes the digest, which the next `recv` returns (truncated to
//!   the reader's buffer with `MSG_TRUNC` set). `recv` with nothing sent
//!   returns the digest of the empty message. `accept` on an operation
//!   socket clones its partial state.
//! - `skcipher`: data queues up to the socket's send budget; `recv`
//!   processes what is queued, whole chunks only while `MSG_MORE` keeps
//!   the request open, and carries the IV forward between pieces (CBC:
//!   the last ciphertext block; CTR: the advanced counter).
//! - `aead`: the queued input is `AAD ‖ plaintext` or
//!   `AAD ‖ ciphertext ‖ tag`; the output repeats the AAD. A tag that does
//!   not verify is `EBADMSG`.
//! - `rng`: each `recv` returns up to 128 bytes; `ALG_SET_KEY` reseeds
//!   (for a DRBG the seed is the personalization string).
//!
//! A transform that needs a key and has none yields "nokey" operation
//! sockets whose every call answers `ENOKEY` until the bound socket gets
//! one; once an operation socket is keyed, the bound socket's options are
//! frozen (`EBUSY`).
//!
//! Requests run in syscall context with the crypto API's synchronous
//! wait ([`narf_crypto::api::run_sync`]); no lock is held across one. An
//! operation socket runs one request at a time: a second caller racing on
//! the same socket gets `EBUSY` where Linux would sleep on the socket lock.
//!
//! Keys live in the crypto API's handles, which wipe them on drop; queued
//! input, partial digests and results are wiped when consumed or when
//! the socket closes.
//!
//! `crypto.af_alg_restrict` (`/proc/sys/crypto`) gates binds as Linux
//! does: at the default level 1 only each type's allowlist is reachable,
//! most of it only with `CAP_NET_ADMIN` or `CAP_SYS_ADMIN`.

use super::*;

use narf_crypto::api::{
    self as capi,
    user::{self as cuser, UserTfm},
    AeadTfm, CryptoError, HashStream, HashTfm, RngTfm, SkcipherTfm,
};
use zeroize::Zeroizing;

/// `AF_ALG` / `PF_ALG`.
pub const AF_ALG: u16 = 38;
/// `SOL_ALG`.
pub const SOL_ALG: u32 = 279;

/// `setsockopt(SOL_ALG)` names and `SOL_ALG` control-message types
/// (`include/uapi/linux/if_alg.h`).
pub const ALG_SET_KEY: u32 = 1;
pub const ALG_SET_IV: u32 = 2;
pub const ALG_SET_OP: u32 = 3;
pub const ALG_SET_AEAD_ASSOCLEN: u32 = 4;
pub const ALG_SET_AEAD_AUTHSIZE: u32 = 5;
pub const ALG_SET_DRBG_ENTROPY: u32 = 6;
pub const ALG_SET_KEY_BY_KEY_SERIAL: u32 = 7;

/// `ALG_SET_OP` values.
pub const ALG_OP_DECRYPT: u32 = 0;
pub const ALG_OP_ENCRYPT: u32 = 1;

/// `MSG_MORE`: more input follows in a later send.
pub const MSG_MORE: u32 = 0x8000;

const PAGE_SIZE: usize = 4096;
/// The only `salg_feat` / `salg_mask` bit `alg_bind` accepts.
const CRYPTO_ALG_KERN_DRIVER_ONLY: u32 = 0x1000;
/// `sizeof(struct sockaddr_alg_new)`: family, type[14], feat, mask.
const SOCKADDR_ALG_HDR: usize = 24;
/// `algif_rng`'s `MAXSIZE`: bytes per receive, entropy and additional
/// input lengths.
const RNG_MAXSIZE: usize = 128;
/// `CMSG_LEN(0)`: an aligned `struct cmsghdr`.
const CMSG_HDR: usize = 16;
/// The longest message handed to a hash driver whole, which takes a copy of
/// it. A longer one is fed in pieces, as one sent with `MSG_MORE` is.
const HASH_MAX_WHOLE: usize = 16 << 20;

const ENOENT: i32 = errno::ENOENT as i32;
const EINVAL: i32 = errno::EINVAL as i32;
const EFAULT: i32 = errno::EFAULT as i32;
const EBUSY: i32 = errno::EBUSY as i32;
const ENOMEM: i32 = errno::ENOMEM as i32;
const EACCES: i32 = errno::EACCES as i32;
const ENOSYS: i32 = errno::ENOSYS as i32;
const ENOKEY: i32 = errno::ENOKEY as i32;
const EMSGSIZE: i32 = errno::EMSGSIZE as i32;
const EOPNOTSUPP: i32 = errno::EOPNOTSUPP as i32;
const ENOPROTOOPT: i32 = errno::ENOPROTOOPT as i32;

/// One `af_alg_allowlist_entry`: a name, and whether an unprivileged
/// caller may bind it at `af_alg_restrict = 1`.
type Allow = (&'static str, bool);

const HASH_ALLOW: &[Allow] = &[
    ("cmac(aes)", false),
    ("hmac(md5)", false),
    ("hmac(sha1)", false),
    ("hmac(sha224)", false),
    ("hmac(sha256)", false),
    ("hmac(sha384)", false),
    ("hmac(sha512)", false),
    ("md4", false),
    ("md5", false),
    ("sha1", true),
    ("sha224", false),
    ("sha256", false),
    ("sha384", false),
    ("sha512", false),
];

const SKCIPHER_ALLOW: &[Allow] = &[
    ("adiantum(xchacha12,aes)", true),
    ("adiantum(xchacha20,aes)", true),
    ("cbc(aes)", false),
    ("cbc(des)", false),
    ("cbc(des3_ede)", false),
    ("cbc(paes)", false),
    ("ctr(aes)", false),
    ("ecb(aes)", false),
    ("ecb(des)", false),
    ("hctr2(aes)", true),
    ("xts(aes)", true),
    ("xts(camellia)", true),
    ("xts(serpent)", true),
    ("xts(twofish)", true),
];

const AEAD_ALLOW: &[Allow] = &[("ccm(aes)", false)];

const RNG_ALLOW: &[Allow] = &[];

fn err(e: i32) -> SocketOpResult {
    SocketOpResult::Err(SockError::Stack(e))
}

/// The errno a crypto API failure reaches userspace as.
fn crypto_errno(e: CryptoError) -> i32 {
    (match e {
        CryptoError::NotFound => errno::ENOENT,
        CryptoError::BadKey | CryptoError::BadIv | CryptoError::BadLength => errno::EINVAL,
        CryptoError::Auth => errno::EBADMSG,
        CryptoError::Duplicate => errno::EEXIST,
        // `crypto_alg_mod_lookup` of an implementation that failed its
        // self-test.
        CryptoError::SelfTest => errno::ELIBBAD,
        CryptoError::NoKey => errno::ENOKEY,
        CryptoError::Hardware | CryptoError::Entropy => errno::EIO,
    }) as i32
}

/// The four `af_alg_type`s.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) enum AlgType {
    Hash,
    Skcipher,
    Aead,
    Rng,
}

impl AlgType {
    fn from_name(name: &[u8]) -> Option<Self> {
        match name {
            b"hash" => Some(Self::Hash),
            b"skcipher" => Some(Self::Skcipher),
            b"aead" => Some(Self::Aead),
            b"rng" => Some(Self::Rng),
            _ => None,
        }
    }

    fn allowlist(self) -> &'static [Allow] {
        match self {
            Self::Hash => HASH_ALLOW,
            Self::Skcipher => SKCIPHER_ALLOW,
            Self::Aead => AEAD_ALLOW,
            Self::Rng => RNG_ALLOW,
        }
    }
}

/// `af_alg_check_restriction`: `ENOENT` for a name the current
/// `crypto.af_alg_restrict` level keeps this caller from.
fn check_restriction(ty: AlgType, name: &str) -> Result<(), i32> {
    match narf_filesystem::procfs::sys_crypto::af_alg_restrict() {
        0 => Ok(()),
        1 => match ty.allowlist().iter().find(|(n, _)| *n == name) {
            Some((_, unprivileged))
                if *unprivileged
                    || crate::handlers::capable(crate::handlers::CAP_NET_ADMIN)
                    || crate::handlers::capable(crate::handlers::CAP_SYS_ADMIN) =>
            {
                Ok(())
            }
            _ => Err(ENOENT),
        },
        _ => Err(ENOENT),
    }
}

/// A DRBG shared by a bound socket and every operation socket accepted
/// from it (`rng_parent_ctx`).
struct RngShared {
    tfm: RngTfm,
    /// `ALG_SET_DRBG_ENTROPY` test entropy, used at the next reseed in
    /// place of kernel entropy.
    entropy: Option<Zeroizing<Vec<u8>>>,
}

/// The transform a bound socket owns. Keyed handles are replaced, never
/// changed in place, so an operation snapshots one and runs without a
/// lock.
#[derive(Clone)]
enum Tfm {
    Hash(Arc<HashTfm>),
    Skcipher(Arc<SkcipherTfm>),
    Aead(Arc<AeadTfm>),
    Rng(Arc<IrqSafeSpinLock<RngShared>>),
}

impl Tfm {
    fn needs_key(&self) -> bool {
        match self {
            Tfm::Hash(t) => t.needs_key(),
            Tfm::Skcipher(t) => t.needs_key(),
            Tfm::Aead(t) => t.needs_key(),
            Tfm::Rng(_) => false,
        }
    }
}

/// A bound socket's algorithm: what its operation sockets share
/// (`alg_sock` of the parent with its `private` transform).
pub(crate) struct Binding {
    ty: AlgType,
    tfm: IrqSafeSpinLock<Tfm>,
    /// Operation sockets accepted from this binding (`alg_sock::refcnt`).
    refcnt: AtomicU32,
    /// Those of them still waiting for a key (`nokey_refcnt`).
    nokey_refcnt: AtomicU32,
}

impl Binding {
    fn snapshot(&self) -> Tfm {
        self.tfm.lock().clone()
    }

    fn rng_test(&self) -> bool {
        match &*self.tfm.lock() {
            Tfm::Rng(shared) => shared.lock().entropy.is_some(),
            _ => false,
        }
    }
}

/// A digest that more input follows for (`MSG_MORE`).
enum OpenHash {
    /// The running state of the hash, as Linux keeps it.
    Stream(Box<HashStream>),
    /// The input so far, for a hash that takes its message whole.
    Whole(Zeroizing<Vec<u8>>),
}

impl OpenHash {
    /// `crypto_ahash_init`.
    fn new(tfm: &HashTfm) -> Result<Self, i32> {
        match tfm.stream() {
            Some(Ok(stream)) => Ok(Self::Stream(Box::new(stream))),
            Some(Err(e)) => Err(crypto_errno(e)),
            None => Ok(Self::Whole(Zeroizing::new(Vec::new()))),
        }
    }

    /// `crypto_ahash_update`. At most `limit` bytes of input are kept.
    fn update(&mut self, data: &[u8], limit: usize) -> Result<(), i32> {
        match self {
            Self::Stream(stream) => {
                stream.update(data);
                Ok(())
            }
            Self::Whole(kept) if data.len() > limit.saturating_sub(kept.len()) => Err(ENOMEM),
            Self::Whole(kept) => append_wiped(kept, data),
        }
    }

    /// `crypto_ahash_final`.
    fn finish(self, tfm: &HashTfm) -> Result<Zeroizing<Vec<u8>>, i32> {
        match self {
            Self::Stream(stream) => Ok(Zeroizing::new(stream.finish())),
            Self::Whole(mut kept) => hash_whole(tfm, core::mem::take(&mut *kept)),
        }
    }

    /// `crypto_ahash_export` and `_import` into another socket.
    fn try_clone(&self) -> Result<Self, i32> {
        match self {
            Self::Stream(stream) => Ok(Self::Stream(stream.clone())),
            Self::Whole(kept) => {
                let mut copy = Zeroizing::new(Vec::new());
                append_wiped(&mut copy, kept)?;
                Ok(Self::Whole(copy))
            }
        }
    }
}

/// `crypto_ahash_digest` by the driver of `tfm`.
fn hash_whole(tfm: &HashTfm, message: Vec<u8>) -> Result<Zeroizing<Vec<u8>>, i32> {
    capi::run_sync(tfm.digest(message))
        .map(Zeroizing::new)
        .map_err(crypto_errno)
}

/// What a send leaves of its digest.
enum FedHash {
    Open(OpenHash),
    Finished(Zeroizing<Vec<u8>>),
}

/// Input for the digest `open`, or for a new one, which ends with it unless
/// `more` follows. After an error the digest is gone.
fn feed_hash(
    open: Option<OpenHash>,
    tfm: &HashTfm,
    data: &[u8],
    more: bool,
    limit: usize,
) -> Result<FedHash, i32> {
    if open.is_none() && !more && data.len() <= HASH_MAX_WHOLE {
        let mut message = Zeroizing::new(Vec::new());
        append_wiped(&mut message, data)?;
        return hash_whole(tfm, core::mem::take(&mut *message)).map(FedHash::Finished);
    }
    let mut open = match open {
        Some(open) => open,
        None => OpenHash::new(tfm)?,
    };
    open.update(data, limit)?;
    if more {
        return Ok(FedHash::Open(open));
    }
    open.finish(tfm).map(FedHash::Finished)
}

#[derive(Default)]
struct HashCtx {
    /// The open digest (`hash_ctx::more`).
    open: Option<OpenHash>,
    /// A finished digest the next `recv` returns.
    result: Option<Zeroizing<Vec<u8>>>,
}

struct CipherCtx {
    /// Queued input (`tsgl_list`); its length is `used`.
    queue: Zeroizing<Vec<u8>>,
    /// The sender has more input for this request.
    more: bool,
    /// A request has been started by a send.
    init: bool,
    enc: bool,
    iv: Zeroizing<Vec<u8>>,
    assoclen: u32,
    /// Queue budget: `max(sk_sndbuf & PAGE_MASK, PAGE_SIZE)`.
    limit: usize,
    /// Input an open request needs before a receive can process any
    /// (`af_alg_wait_for_data`'s `min`): the skcipher's chunk size; an
    /// AEAD request is processed whole, so never while it is open.
    min: usize,
}

impl CipherCtx {
    fn room(&self) -> usize {
        self.limit.saturating_sub(self.queue.len())
    }

    /// `af_alg_writable`.
    fn writable(&self) -> bool {
        self.room() >= PAGE_SIZE
    }

    /// `af_alg_poll`.
    fn poll_mask(&self) -> u32 {
        let mut mask = 0;
        if !self.more || !self.queue.is_empty() {
            mask |= narf_filesystem::POLL_IN;
        }
        if self.writable() {
            mask |= narf_filesystem::POLL_OUT;
        }
        mask
    }

    /// What a blocked send or receive waits for: `POLL_OUT` as in
    /// [`Self::poll_mask`], `POLL_IN` only once a receive can make progress
    /// (`af_alg_wait_for_data`). Narrower than `af_alg_poll`, which reports
    /// an idle socket readable; a receive parked on that would re-run
    /// without end.
    fn wake_mask(&self) -> u32 {
        let mut mask = 0;
        if self.init && (!self.more || self.queue.len() >= self.min) {
            mask |= narf_filesystem::POLL_IN;
        }
        if self.writable() {
            mask |= narf_filesystem::POLL_OUT;
        }
        mask
    }
}

#[derive(Default)]
struct RngCtx {
    /// `ALG_SET_DRBG_ENTROPY` was set when this socket was accepted: it
    /// takes additional input by `sendmsg` (`algif_rng_test_ops`).
    test: bool,
    addtl: Option<Zeroizing<Vec<u8>>>,
}

enum OpKind {
    Hash(HashCtx),
    Cipher(CipherCtx),
    Rng(RngCtx),
}

struct OpCtx {
    /// A request of this socket is running outside the lock.
    busy: bool,
    kind: OpKind,
}

/// An operation socket accepted from a bound socket.
pub(crate) struct OpSock {
    binding: Arc<Binding>,
    /// Accepted before the transform had its key; every call re-checks
    /// (`nokey_refcnt` of the child).
    nokey: AtomicBool,
    ctx: IrqSafeSpinLock<OpCtx>,
}

impl OpSock {
    fn new(binding: Arc<Binding>, nokey: bool, kind: OpKind) -> Arc<Self> {
        binding.refcnt.fetch_add(1, Ordering::AcqRel);
        if nokey {
            binding.nokey_refcnt.fetch_add(1, Ordering::AcqRel);
        }
        Arc::new(OpSock {
            binding,
            nokey: AtomicBool::new(nokey),
            ctx: IrqSafeSpinLock::new(OpCtx { busy: false, kind }),
        })
    }

    /// `*_check_key`: a nokey socket becomes keyed once the bound socket
    /// has a key, and answers `ENOKEY` until then.
    fn check_key(&self) -> Result<(), i32> {
        if !self.nokey.load(Ordering::Acquire) {
            return Ok(());
        }
        if self.binding.snapshot().needs_key() {
            return Err(ENOKEY);
        }
        if self.nokey.swap(false, Ordering::AcqRel) {
            self.binding.nokey_refcnt.fetch_sub(1, Ordering::AcqRel);
        }
        Ok(())
    }

    fn poll_mask(&self) -> u32 {
        match &self.ctx.lock().kind {
            OpKind::Cipher(c) => c.poll_mask(),
            // `algif_hash` and `algif_rng` have no poll: never ready.
            OpKind::Hash(_) | OpKind::Rng(_) => 0,
        }
    }

    /// The readiness a parked send or receive waits on.
    fn wake_mask(&self) -> u32 {
        match &self.ctx.lock().kind {
            OpKind::Cipher(c) => c.wake_mask(),
            // Their sends and receives never wait.
            OpKind::Hash(_) | OpKind::Rng(_) => 0,
        }
    }
}

impl Drop for OpSock {
    /// `af_alg_release_parent`.
    fn drop(&mut self) {
        if self.nokey.load(Ordering::Acquire) {
            self.binding.nokey_refcnt.fetch_sub(1, Ordering::AcqRel);
        }
        self.binding.refcnt.fetch_sub(1, Ordering::AcqRel);
    }
}

/// An `AF_ALG` socket's state.
pub(crate) enum AlgState {
    /// Created, not bound.
    Unbound,
    /// Bound to an algorithm; `accept` hands out operation sockets.
    Bound(Arc<Binding>),
    /// An operation socket.
    Op(Arc<OpSock>),
}

impl AlgState {
    /// `sock_poll`'s answer: bound and unbound sockets have no poll.
    pub(crate) fn poll_mask(&self) -> u32 {
        match self {
            AlgState::Op(op) => op.poll_mask(),
            AlgState::Unbound | AlgState::Bound(_) => 0,
        }
    }

    /// The readiness cell's mask: what wakes a parked send or receive (and
    /// a parked poller, which then rescans with [`Self::poll_mask`]).
    pub(crate) fn wake_mask(&self) -> u32 {
        match self {
            AlgState::Op(op) => op.wake_mask(),
            AlgState::Unbound | AlgState::Bound(_) => 0,
        }
    }
}

#[derive(Clone)]
enum Snapshot {
    Unbound,
    Bound(Arc<Binding>),
    Op(Arc<OpSock>),
}

/// Append to a wiped buffer without leaving a copy behind in a freed
/// allocation: growth moves the bytes into a fresh buffer and wipes the
/// old one.
fn append_wiped(buf: &mut Zeroizing<Vec<u8>>, data: &[u8]) -> Result<(), i32> {
    if buf.capacity() - buf.len() < data.len() {
        let want = buf
            .len()
            .checked_add(data.len())
            .ok_or(ENOMEM)?
            .max(buf.capacity().saturating_mul(2))
            .max(64);
        let mut grown = Vec::new();
        grown.try_reserve_exact(want).map_err(|_| ENOMEM)?;
        grown.extend_from_slice(buf);
        *buf = Zeroizing::new(grown);
    }
    buf.extend_from_slice(data);
    Ok(())
}

/// Take the first `n` queued bytes, wiping what the queue no longer holds.
fn take_front(queue: &mut Zeroizing<Vec<u8>>, n: usize) -> Zeroizing<Vec<u8>> {
    let taken = Zeroizing::new(queue[..n].to_vec());
    queue.drain(..n);
    // `drain` leaves the moved-down tail's old copy in spare capacity.
    queue.spare_capacity_mut().iter_mut().for_each(|b| {
        b.write(0);
    });
    taken
}

/// The control messages one `sendmsg` carried (`af_alg_control`).
#[derive(Default)]
struct Control {
    iv: Option<Vec<u8>>,
    op: u32,
    assoclen: u32,
}

fn read_u32(b: &[u8]) -> u32 {
    u32::from_ne_bytes([b[0], b[1], b[2], b[3]])
}

/// `af_alg_cmsg_send`: read every `SOL_ALG` record, skip other levels.
fn parse_control(control: &[u8]) -> Result<Control, i32> {
    let mut con = Control::default();
    let mut off = 0usize;
    while off
        .checked_add(CMSG_HDR)
        .is_some_and(|end| end <= control.len())
    {
        let hdr = &control[off..off + CMSG_HDR];
        let len = u64::from_ne_bytes(hdr[0..8].try_into().unwrap_or([0; 8]));
        let level = read_u32(&hdr[8..12]);
        let kind = read_u32(&hdr[12..16]);
        // CMSG_OK.
        if len < CMSG_HDR as u64 || len > (control.len() - off) as u64 {
            return Err(EINVAL);
        }
        let len = len as usize;
        if level == SOL_ALG {
            let data = &control[off + CMSG_HDR..off + len];
            match kind {
                ALG_SET_IV => {
                    if data.len() < 4 {
                        return Err(EINVAL);
                    }
                    let ivlen = read_u32(data) as usize;
                    if data.len() - 4 < ivlen {
                        return Err(EINVAL);
                    }
                    con.iv = Some(data[4..4 + ivlen].to_vec());
                }
                ALG_SET_OP => {
                    if data.len() < 4 {
                        return Err(EINVAL);
                    }
                    con.op = read_u32(data);
                }
                ALG_SET_AEAD_ASSOCLEN => {
                    if data.len() < 4 {
                        return Err(EINVAL);
                    }
                    con.assoclen = read_u32(data);
                    if con.assoclen >= 0x8000_0000 {
                        return Err(EINVAL);
                    }
                }
                _ => return Err(EINVAL),
            }
        }
        // CMSG_NXTHDR: the next header starts at the aligned end.
        match off.checked_add((len + 7) & !7) {
            Some(next) => off = next,
            None => break,
        }
    }
    Ok(con)
}

/// The skcipher's `chunksize`: the unit a request may be split at while
/// more input follows. Counter and stream modes are byte-granular but
/// advance their keystream in whole blocks (`ctr(...)`'s counter block is
/// its cipher's block: 16 bytes for AES, 8 for `ctr(des3_ede)`).
fn chunk_size(info: &capi::AlgInfo) -> usize {
    let name = info.name.as_str();
    if name.starts_with("ctr(") {
        info.iv_size.max(1)
    } else if name.starts_with("rfc3686(") {
        16
    } else if name.starts_with("chacha") || name.starts_with("xchacha") {
        64
    } else {
        info.block_size.max(1)
    }
}

/// The IV the next piece of a split request continues from: CBC chains
/// through the last ciphertext block, CTR through the counter (the whole
/// IV, big-endian) advanced by every block consumed (a final partial
/// block included), LRW through the block index advanced by the blocks
/// consumed. Other modes restart from the same IV, as their Linux
/// implementations leave `req->iv` untouched.
fn next_iv(info: &capi::AlgInfo, iv: &[u8], last_ct: &[u8], len: usize) -> Option<Vec<u8>> {
    let name = info.name.as_str();
    if name.starts_with("cbc(") {
        if last_ct.len() == iv.len() && !iv.is_empty() {
            return Some(last_ct.to_vec());
        }
        return None;
    }
    if name.starts_with("ctr(") && !iv.is_empty() {
        return Some(be_add(iv, len.div_ceil(iv.len()) as u128));
    }
    if name.starts_with("lrw(") && iv.len() == 16 {
        return Some(be_add(iv, (len / 16) as u128));
    }
    None
}

/// `iv + n`, the IV read as a big-endian integer of its own width,
/// wrapping (`crypto_inc` applied `n` times).
fn be_add(iv: &[u8], mut n: u128) -> Vec<u8> {
    let mut out = iv.to_vec();
    let mut carry = 0u16;
    for b in out.iter_mut().rev() {
        if n == 0 && carry == 0 {
            break;
        }
        let sum = u16::from(*b) + (n & 0xff) as u16 + carry;
        *b = sum as u8;
        carry = sum >> 8;
        n >>= 8;
    }
    out
}

impl SocketFile {
    fn alg_snapshot(&self) -> Snapshot {
        match &*self.state.lock() {
            SocketState::Alg(AlgState::Bound(b)) => Snapshot::Bound(b.clone()),
            SocketState::Alg(AlgState::Op(op)) => Snapshot::Op(op.clone()),
            _ => Snapshot::Unbound,
        }
    }

    /// `max(sk_sndbuf & PAGE_MASK, PAGE_SIZE)`.
    fn alg_limit(&self) -> usize {
        let sndbuf = self.options.lock().sndbuf as usize;
        (sndbuf & !(PAGE_SIZE - 1)).max(PAGE_SIZE)
    }

    /// Reconcile the readiness cell with the operation socket's state and
    /// wake waiters (`af_alg_data_wakeup` / `af_alg_wmem_wakeup`).
    fn alg_wake(&self, op: &OpSock) {
        let mask = op.wake_mask();
        let both = narf_filesystem::POLL_IN | narf_filesystem::POLL_OUT;
        self.dgram_readiness.set(mask & both, both & !mask);
        if mask != 0 {
            self.dgram_readiness.notify(mask);
        }
        narf_net::readiness::notify(0);
    }

    /// Everything `dispatch_op` routes for an `AF_ALG` socket.
    pub(super) fn dispatch_alg(self: &Arc<Self>, op: SocketOp<'_>) -> SocketOpResult {
        match op {
            SocketOp::Bind { addr } => self.alg_bind(&addr),
            SocketOp::Accept => self.alg_accept(),
            SocketOp::Send { buf, flags, .. } => self.alg_sendmsg(buf, flags, None),
            SocketOp::Recv { buf, .. } => self.alg_recv(buf),
            SocketOp::SetSockOpt { level, name, value } if level == SOL_SOCKET => {
                self.handle_setsockopt(level, name, value)
            }
            SocketOp::SetSockOpt { level, name, value } => {
                let mut fetch = |dst: &mut [u8]| {
                    let n = dst.len();
                    dst.copy_from_slice(&value[..n]);
                    true
                };
                match self.alg_setsockopt(level, name, value.len(), &mut fetch) {
                    Ok(()) => SocketOpResult::Ok(0),
                    Err(e) => err(e),
                }
            }
            SocketOp::GetSockOpt { level, name, buf } if level == SOL_SOCKET => {
                self.handle_getsockopt(level, name, buf)
            }
            // No `AF_ALG` proto_ops has getsockopt, and listen, connect,
            // shutdown and getname are `sock_no_*`.
            _ => err(EOPNOTSUPP),
        }
    }

    /// `alg_bind`.
    fn alg_bind(&self, addr: &SockAddr) -> SocketOpResult {
        if matches!(self.alg_snapshot(), Snapshot::Op(_)) {
            return err(EOPNOTSUPP);
        }
        // `addr` holds the bytes after `salg_family`.
        let body = &addr.body;
        let addr_len = body.len() + 2;
        if addr_len < SOCKADDR_ALG_HDR + 1 {
            return err(EINVAL);
        }
        let feat = read_u32(&body[14..18]);
        let mask = read_u32(&body[18..22]);
        if (feat | mask) & !CRYPTO_ALG_KERN_DRIVER_ONLY != 0 {
            return err(EINVAL);
        }
        // `salg_type[13]` and the last byte of `salg_name` are forced to
        // NUL, so both strings end inside the address.
        let ty_field = &body[0..13];
        let ty_name = &ty_field[..ty_field.iter().position(|&b| b == 0).unwrap_or(13)];
        let name_field = &body[SOCKADDR_ALG_HDR - 2..body.len() - 1];
        let name_bytes = &name_field[..name_field
            .iter()
            .position(|&b| b == 0)
            .unwrap_or(name_field.len())];
        let Some(ty) = AlgType::from_name(ty_name) else {
            return err(ENOENT);
        };
        let Ok(name) = core::str::from_utf8(name_bytes) else {
            return err(ENOENT);
        };
        if let Err(e) = check_restriction(ty, name) {
            return err(e);
        }
        let tfm = match ty {
            AlgType::Hash => cuser::alloc_hash_user(name).map(|t| Tfm::Hash(Arc::new(t))),
            AlgType::Skcipher => {
                cuser::alloc_skcipher_user(name).map(|t| Tfm::Skcipher(Arc::new(t)))
            }
            AlgType::Aead => cuser::alloc_aead_user(name).map(|t| Tfm::Aead(Arc::new(t))),
            AlgType::Rng => cuser::alloc_rng_user(name).map(|tfm| {
                Tfm::Rng(Arc::new(IrqSafeSpinLock::new(RngShared {
                    tfm,
                    entropy: None,
                })))
            }),
        };
        let tfm = match tfm {
            Ok(t) => t,
            Err(e) => return err(crypto_errno(e)),
        };
        let binding = Arc::new(Binding {
            ty,
            tfm: IrqSafeSpinLock::new(tfm),
            refcnt: AtomicU32::new(0),
            nokey_refcnt: AtomicU32::new(0),
        });
        let mut state = self.state.lock();
        match &mut *state {
            // A bound socket may be rebound while nothing was accepted
            // from it.
            SocketState::Alg(AlgState::Bound(b)) if b.refcnt.load(Ordering::Acquire) != 0 => {
                err(EBUSY)
            }
            SocketState::Alg(slot @ (AlgState::Bound(_) | AlgState::Unbound)) => {
                *slot = AlgState::Bound(binding);
                SocketOpResult::Ok(0)
            }
            _ => err(EOPNOTSUPP),
        }
    }

    /// `alg_setsockopt` for every level but `SOL_SOCKET`. `optlen` is the
    /// caller's option length; `fetch` copies that many bytes of the
    /// option value (false: the copy faulted). Errors are errnos.
    pub(crate) fn alg_setsockopt(
        &self,
        level: u32,
        name: u32,
        optlen: usize,
        fetch: &mut dyn FnMut(&mut [u8]) -> bool,
    ) -> Result<(), i32> {
        let binding = match self.alg_snapshot() {
            // Operation sockets have no setsockopt.
            Snapshot::Op(_) => return Err(EOPNOTSUPP),
            Snapshot::Unbound => return Err(ENOPROTOOPT),
            Snapshot::Bound(b) => b,
        };
        // Options are frozen once a keyed operation socket exists.
        if binding.refcnt.load(Ordering::Acquire) != binding.nokey_refcnt.load(Ordering::Acquire) {
            return Err(EBUSY);
        }
        if level != SOL_ALG {
            return Err(ENOPROTOOPT);
        }
        match name {
            ALG_SET_KEY => {
                // `sock_kmalloc` against `net.core.optmem_max`.
                if optlen >= narf_filesystem::procfs::sys_net::optmem_max() {
                    return Err(ENOMEM);
                }
                let mut key = Zeroizing::new(alloc::vec![0u8; optlen]);
                if optlen != 0 && !fetch(&mut key) {
                    return Err(EFAULT);
                }
                alg_setkey(&binding, &key)
            }
            ALG_SET_KEY_BY_KEY_SERIAL => {
                if optlen != 4 {
                    return Err(EINVAL);
                }
                let mut raw = [0u8; 4];
                if !fetch(&mut raw) {
                    return Err(EFAULT);
                }
                let key = crate::keyring::user_key_payload(i32::from_ne_bytes(raw))
                    .map_err(|e| e as i32)?;
                alg_setkey(&binding, &key)
            }
            ALG_SET_AEAD_AUTHSIZE => {
                // The value is the option length; `optval` is not read.
                let mut tfm = binding.tfm.lock();
                let Tfm::Aead(aead) = &*tfm else {
                    return Err(ENOPROTOOPT);
                };
                let mut next = aead.duplicate();
                next.set_tag_len(optlen).map_err(crypto_errno)?;
                *tfm = Tfm::Aead(Arc::new(next));
                Ok(())
            }
            ALG_SET_DRBG_ENTROPY => {
                let Tfm::Rng(shared) = binding.snapshot() else {
                    return Err(ENOPROTOOPT);
                };
                if !crate::handlers::capable(crate::handlers::CAP_SYS_ADMIN) {
                    return Err(EACCES);
                }
                if shared.lock().entropy.is_some() {
                    return Err(EINVAL);
                }
                if optlen > RNG_MAXSIZE {
                    return Err(EMSGSIZE);
                }
                if optlen == 0 {
                    return Ok(());
                }
                let mut entropy = Zeroizing::new(alloc::vec![0u8; optlen]);
                if !fetch(&mut entropy) {
                    return Err(EFAULT);
                }
                let mut shared = shared.lock();
                if shared.entropy.is_some() {
                    return Err(EINVAL);
                }
                shared.entropy = Some(entropy);
                Ok(())
            }
            _ => Err(ENOPROTOOPT),
        }
    }

    /// `af_alg_accept` on a bound socket, `hash_accept` on a hash
    /// operation socket.
    fn alg_accept(self: &Arc<Self>) -> SocketOpResult {
        let op = match self.alg_snapshot() {
            Snapshot::Unbound => return err(EINVAL),
            Snapshot::Bound(binding) => {
                let tfm = binding.snapshot();
                let nokey = tfm.needs_key();
                let kind = match &tfm {
                    Tfm::Hash(_) => OpKind::Hash(HashCtx::default()),
                    Tfm::Skcipher(t) => {
                        OpKind::Cipher(self.alg_cipher_ctx(t.info().iv_size, chunk_size(t.info())))
                    }
                    Tfm::Aead(t) => {
                        OpKind::Cipher(self.alg_cipher_ctx(t.info().iv_size, usize::MAX))
                    }
                    Tfm::Rng(_) => OpKind::Rng(RngCtx {
                        test: binding.rng_test(),
                        addtl: None,
                    }),
                };
                OpSock::new(binding, nokey, kind)
            }
            Snapshot::Op(op) => {
                // Only `algif_hash` operation sockets accept (to clone a
                // partial digest); the other types are `sock_no_accept`.
                if op.binding.ty != AlgType::Hash {
                    return err(EOPNOTSUPP);
                }
                if let Err(e) = op.check_key() {
                    return err(e);
                }
                let cloned = {
                    let ctx = op.ctx.lock();
                    if ctx.busy {
                        return err(EBUSY);
                    }
                    let OpKind::Hash(h) = &ctx.kind else {
                        return err(EOPNOTSUPP);
                    };
                    match h.open.as_ref().map(OpenHash::try_clone).transpose() {
                        Ok(open) => HashCtx { open, result: None },
                        Err(e) => return err(e),
                    }
                };
                OpSock::new(op.binding.clone(), false, OpKind::Hash(cloned))
            }
        };
        let child = SocketFile::with_protocol(AF_ALG, SOCK_SEQPACKET, 0);
        *child.state.lock() = SocketState::Alg(AlgState::Op(op.clone()));
        child.alg_wake(&op);
        SocketOpResult::Accepted {
            socket: child,
            peer: None,
        }
    }

    fn alg_cipher_ctx(&self, ivsize: usize, min: usize) -> CipherCtx {
        CipherCtx {
            queue: Zeroizing::new(Vec::new()),
            more: false,
            init: false,
            enc: false,
            iv: Zeroizing::new(alloc::vec![0u8; ivsize]),
            assoclen: 0,
            limit: self.alg_limit(),
            min,
        }
    }

    /// `sendmsg` / `send` / `write` on an `AF_ALG` socket. `control` is
    /// the raw ancillary buffer of a `sendmsg` with `msg_controllen != 0`.
    pub(crate) fn alg_sendmsg(
        &self,
        buf: &[u8],
        flags: u32,
        control: Option<&[u8]>,
    ) -> SocketOpResult {
        let Snapshot::Op(op) = self.alg_snapshot() else {
            return err(EOPNOTSUPP);
        };
        if let Err(e) = op.check_key() {
            return err(e);
        }
        let result = match op.binding.snapshot() {
            Tfm::Hash(tfm) => self.alg_hash_send(&op, &tfm, buf, flags),
            Tfm::Skcipher(tfm) => {
                self.alg_cipher_send(&op, tfm.info().iv_size, buf, flags, control)
            }
            Tfm::Aead(tfm) => self.alg_cipher_send(&op, tfm.info().iv_size, buf, flags, control),
            Tfm::Rng(_) => self.alg_rng_send(&op, buf),
        };
        self.alg_wake(&op);
        result
    }

    /// `hash_sendmsg`.
    fn alg_hash_send(&self, op: &OpSock, tfm: &HashTfm, buf: &[u8], flags: u32) -> SocketOpResult {
        let more = flags & MSG_MORE != 0;
        let open = {
            let mut ctx = op.ctx.lock();
            if ctx.busy {
                return err(EBUSY);
            }
            let OpKind::Hash(h) = &mut ctx.kind else {
                return err(EOPNOTSUPP);
            };
            if h.open.is_none() {
                // A finished digest nobody read is discarded.
                h.result = None;
                if buf.is_empty() {
                    return SocketOpResult::Ok(0);
                }
            } else if buf.is_empty() && more {
                return SocketOpResult::Ok(0);
            }
            let open = h.open.take();
            ctx.busy = true;
            open
        };
        let fed = feed_hash(open, tfm, buf, more, self.alg_limit());
        let mut ctx = op.ctx.lock();
        ctx.busy = false;
        let OpKind::Hash(h) = &mut ctx.kind else {
            return err(EOPNOTSUPP);
        };
        match fed {
            Ok(FedHash::Open(open)) => h.open = Some(open),
            Ok(FedHash::Finished(digest)) => h.result = Some(digest),
            Err(e) => return err(e),
        }
        SocketOpResult::Ok(buf.len() as u64)
    }

    /// `af_alg_sendmsg` for skcipher and aead operation sockets.
    fn alg_cipher_send(
        &self,
        op: &OpSock,
        ivsize: usize,
        buf: &[u8],
        flags: u32,
        control: Option<&[u8]>,
    ) -> SocketOpResult {
        let mut con = None;
        if let Some(raw) = control.filter(|c| !c.is_empty()) {
            let parsed = match parse_control(raw) {
                Ok(c) => c,
                Err(e) => return err(e),
            };
            if parsed.op != ALG_OP_ENCRYPT && parsed.op != ALG_OP_DECRYPT {
                return err(EINVAL);
            }
            if parsed.iv.as_ref().is_some_and(|iv| iv.len() != ivsize) {
                return err(EINVAL);
            }
            con = Some(parsed);
        }
        let limit = self.alg_limit();
        let mut ctx = op.ctx.lock();
        if ctx.busy {
            return err(EBUSY);
        }
        let OpKind::Cipher(c) = &mut ctx.kind else {
            return err(EOPNOTSUPP);
        };
        c.limit = limit;
        // A request was finished without MSG_MORE and not yet read.
        if c.init && !c.more && !c.queue.is_empty() {
            return err(EINVAL);
        }
        c.init = true;
        if let Some(con) = con {
            c.enc = con.op == ALG_OP_ENCRYPT;
            if let Some(iv) = con.iv {
                c.iv = Zeroizing::new(iv);
            }
            c.assoclen = con.assoclen;
        }
        if buf.is_empty() {
            c.more = flags & MSG_MORE != 0;
            return SocketOpResult::Ok(0);
        }
        if !c.writable() {
            // `af_alg_wait_for_wmem`: the caller blocks for POLL_OUT or
            // gets EAGAIN.
            return SocketOpResult::Err(SockError::WouldBlock);
        }
        let take = buf.len().min(c.room());
        if let Err(e) = append_wiped(&mut c.queue, &buf[..take]) {
            return err(e);
        }
        // A send cut short by the queue budget leaves the request open:
        // the rest of this send is still to come.
        c.more = take < buf.len() || flags & MSG_MORE != 0;
        SocketOpResult::Ok(take as u64)
    }

    /// `rng_test_sendmsg`: additional input for the next generate. Plain
    /// rng operation sockets have no sendmsg.
    fn alg_rng_send(&self, op: &OpSock, buf: &[u8]) -> SocketOpResult {
        let mut ctx = op.ctx.lock();
        let OpKind::Rng(r) = &mut ctx.kind else {
            return err(EOPNOTSUPP);
        };
        if !r.test {
            return err(EOPNOTSUPP);
        }
        if buf.len() > RNG_MAXSIZE {
            return err(EMSGSIZE);
        }
        r.addtl = Some(Zeroizing::new(buf.to_vec()));
        SocketOpResult::Ok(buf.len() as u64)
    }

    /// `recvmsg` / `recv` / `read` on an `AF_ALG` socket. A receive that
    /// would wait answers `WouldBlock`; the syscall layer turns that into
    /// `EAGAIN` or a wait for `POLL_IN` (`af_alg_wait_for_data`).
    fn alg_recv(&self, buf: &mut [u8]) -> SocketOpResult {
        let Snapshot::Op(op) = self.alg_snapshot() else {
            return err(EOPNOTSUPP);
        };
        if let Err(e) = op.check_key() {
            return err(e);
        }
        let result = match op.binding.snapshot() {
            Tfm::Hash(tfm) => self.alg_hash_recv(&op, &tfm, buf),
            Tfm::Skcipher(tfm) => self.alg_skcipher_recv(&op, &tfm, buf),
            Tfm::Aead(tfm) => self.alg_aead_recv(&op, &tfm, buf),
            Tfm::Rng(shared) => self.alg_rng_recv(&op, &shared, buf),
        };
        self.alg_wake(&op);
        result
    }

    /// `hash_recvmsg`: the open digest finished, or the finished one, or
    /// the digest of nothing; truncated to `buf` with `MSG_TRUNC`.
    fn alg_hash_recv(&self, op: &OpSock, tfm: &HashTfm, buf: &mut [u8]) -> SocketOpResult {
        let ds = tfm.digest_size();
        let (open, finished) = {
            let mut ctx = op.ctx.lock();
            if ctx.busy {
                return err(EBUSY);
            }
            let OpKind::Hash(h) = &mut ctx.kind else {
                return err(EOPNOTSUPP);
            };
            let (open, finished) = (h.open.take(), h.result.take());
            ctx.busy = open.is_some() || finished.is_none();
            (open, finished)
        };
        let digest = match (open, finished) {
            (None, Some(digest)) => Ok(digest),
            (open, _) => {
                let digest = match open {
                    Some(open) => open.finish(tfm),
                    None => hash_whole(tfm, Vec::new()),
                };
                op.ctx.lock().busy = false;
                digest
            }
        };
        let digest = match digest {
            Ok(d) => d,
            Err(e) => return err(e),
        };
        let n = buf.len().min(ds).min(digest.len());
        buf[..n].copy_from_slice(&digest[..n]);
        if buf.len() < ds {
            SocketOpResult::ReceivedTruncated {
                copied: n,
                full_len: n,
                peer: None,
            }
        } else {
            SocketOpResult::Received { n, peer: None }
        }
    }

    /// `_skcipher_recvmsg`. One pass covers everything a Linux receive
    /// would process before it next waits; a receive buffer larger than
    /// the queued input returns what was processed instead of waiting for
    /// more.
    fn alg_skcipher_recv(&self, op: &OpSock, tfm: &SkcipherTfm, buf: &mut [u8]) -> SocketOpResult {
        let info = tfm.info();
        let bs = chunk_size(info);
        let (input, enc, iv) = {
            let mut ctx = op.ctx.lock();
            if ctx.busy {
                return err(EBUSY);
            }
            let OpKind::Cipher(c) = &mut ctx.kind else {
                return err(EOPNOTSUPP);
            };
            let used = c.queue.len();
            if !c.init || (c.more && used < bs) {
                return SocketOpResult::Err(SockError::WouldBlock);
            }
            let mut len = buf.len().min(used);
            if c.more || len < used {
                if len < bs {
                    return err(EINVAL);
                }
                len -= len % bs;
            }
            let input = take_front(&mut c.queue, len);
            c.init = c.more;
            let (enc, iv) = (c.enc, Zeroizing::new(c.iv.to_vec()));
            if len == 0 {
                return SocketOpResult::Received { n: 0, peer: None };
            }
            ctx.busy = true;
            (input, enc, iv)
        };
        let mut input = input;
        let len = input.len();
        // CBC decryption chains through the last *input* block.
        let last_in = Zeroizing::new(input[len.saturating_sub(iv.len())..].to_vec());
        // The request owns its input from here (`CryptoFuture`s own their
        // buffers).
        let data = core::mem::take(&mut *input);
        let fut = if enc {
            tfm.encrypt(&iv, data)
        } else {
            tfm.decrypt(&iv, data)
        };
        let out = capi::run_sync(fut).map(Zeroizing::new);
        let mut ctx = op.ctx.lock();
        ctx.busy = false;
        let out = match out {
            Ok(o) if o.len() == len => o,
            Ok(_) => return err(EINVAL),
            Err(e) => return err(crypto_errno(e)),
        };
        if let OpKind::Cipher(c) = &mut ctx.kind {
            let last_ct = if enc {
                &out[len.saturating_sub(iv.len())..]
            } else {
                &last_in[..]
            };
            if let Some(next) = next_iv(info, &iv, last_ct, len) {
                c.iv = Zeroizing::new(next);
            }
        }
        drop(ctx);
        buf[..len].copy_from_slice(&out);
        SocketOpResult::Received { n: len, peer: None }
    }

    /// `_aead_recvmsg`: one AEAD request over the queued
    /// `AAD ‖ text`; the output repeats the AAD.
    fn alg_aead_recv(&self, op: &OpSock, tfm: &AeadTfm, buf: &mut [u8]) -> SocketOpResult {
        let authsize = tfm.tag_len();
        let (input, enc, iv, assoclen, outlen) = {
            let mut ctx = op.ctx.lock();
            if ctx.busy {
                return err(EBUSY);
            }
            let OpKind::Cipher(c) = &mut ctx.kind else {
                return err(EOPNOTSUPP);
            };
            if !c.init || c.more {
                return SocketOpResult::Err(SockError::WouldBlock);
            }
            let used = c.queue.len();
            let assoclen = c.assoclen as usize;
            let enc = c.enc;
            // `aead_sufficient_data`.
            if used < assoclen.saturating_add(if enc { 0 } else { authsize }) {
                return err(EINVAL);
            }
            let mut outlen = if enc {
                used + authsize
            } else {
                used - authsize
            };
            let mut text = used - assoclen;
            // A short receive buffer shrinks the request, not the output.
            if buf.len() < outlen {
                let less = outlen - buf.len();
                if text < less + if enc { 0 } else { authsize } {
                    return err(EINVAL);
                }
                text -= less;
                outlen -= less;
            }
            let input = take_front(&mut c.queue, assoclen + text);
            c.init = c.more;
            let iv = Zeroizing::new(c.iv.to_vec());
            ctx.busy = true;
            (input, enc, iv, assoclen, outlen)
        };
        let aad = input[..assoclen].to_vec();
        let text = input[assoclen..].to_vec();
        let fut = if enc {
            tfm.seal(&iv, aad, text)
        } else {
            tfm.open(&iv, aad, text)
        };
        let out = capi::run_sync(fut).map(Zeroizing::new);
        op.ctx.lock().busy = false;
        let out = match out {
            Ok(o) => o,
            Err(e) => return err(crypto_errno(e)),
        };
        if assoclen + out.len() != outlen {
            return err(EINVAL);
        }
        buf[..assoclen].copy_from_slice(&input[..assoclen]);
        buf[assoclen..outlen].copy_from_slice(&out);
        SocketOpResult::Received {
            n: outlen,
            peer: None,
        }
    }

    /// `rng_recvmsg` / `rng_test_recvmsg`: up to 128 bytes per call.
    fn alg_rng_recv(
        &self,
        op: &OpSock,
        shared: &IrqSafeSpinLock<RngShared>,
        buf: &mut [u8],
    ) -> SocketOpResult {
        let addtl = {
            let mut ctx = op.ctx.lock();
            match &mut ctx.kind {
                OpKind::Rng(r) => r.addtl.take(),
                _ => return err(EOPNOTSUPP),
            }
        };
        let len = buf.len().min(RNG_MAXSIZE);
        if len == 0 {
            return SocketOpResult::Received { n: 0, peer: None };
        }
        let mut out = Zeroizing::new([0u8; RNG_MAXSIZE]);
        let addtl: &[u8] = addtl.as_deref().map_or(&[], |a| &a[..]);
        if let Err(e) = shared.lock().tfm.generate(addtl, &mut out[..len]) {
            return err(crypto_errno(e));
        }
        buf[..len].copy_from_slice(&out[..len]);
        SocketOpResult::Received { n: len, peer: None }
    }
}

/// `type->setkey` on a bound socket's transform. A failed key leaves the
/// transform wanting one, as `crypto_*_setkey` sets `CRYPTO_TFM_NEED_KEY`
/// on failure.
fn alg_setkey(binding: &Binding, key: &[u8]) -> Result<(), i32> {
    let current = binding.snapshot();
    match current {
        Tfm::Hash(t) => {
            // `shash_no_setkey` / `ahash_nosetkey`.
            if !t.takes_key() {
                return Err(ENOSYS);
            }
            let mut next = t.unkeyed();
            let res = next.setkey(key);
            *binding.tfm.lock() = Tfm::Hash(Arc::new(if res.is_ok() { next } else { t.unkeyed() }));
            res.map_err(crypto_errno)
        }
        Tfm::Skcipher(t) => {
            let mut next = t.unkeyed();
            let res = next.setkey(key);
            *binding.tfm.lock() =
                Tfm::Skcipher(Arc::new(if res.is_ok() { next } else { t.unkeyed() }));
            res.map_err(crypto_errno)
        }
        Tfm::Aead(t) => {
            let mut next = t.unkeyed();
            let res = next.setkey(key);
            *binding.tfm.lock() = Tfm::Aead(Arc::new(if res.is_ok() { next } else { t.unkeyed() }));
            res.map_err(crypto_errno)
        }
        // `crypto_rng_reset`: for a DRBG the seed is the personalization
        // string over fresh entropy (or the test entropy).
        Tfm::Rng(shared) => {
            let mut shared = shared.lock();
            let entropy = shared
                .entropy
                .as_ref()
                .map(|e| e.to_vec())
                .map(Zeroizing::new);
            let seed: &[u8] = entropy.as_deref().map_or(&[], |e| &e[..]);
            shared.tfm.reset(seed, key).map_err(crypto_errno)
        }
    }
}
