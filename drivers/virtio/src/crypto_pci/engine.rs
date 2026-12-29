// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Related Linux source (v7.3-rc4): drivers/crypto/virtio/virtio_crypto_core.c,
// drivers/crypto/virtio/virtio_crypto_skcipher_algs.c,
// drivers/crypto/virtio/virtio_crypto_akcipher_algs.c.
// Linux kernel credits: see LICENSES.md.

//! The transport-independent half of the driver: sessions and data
//! requests over any [`Transport`] — the PCI device
//! ([`super::device`]) or the software device model
//! ([`super::model`]).
//!
//! Sessions are created on demand and cached per (parameters, key),
//! the per-tfm session Linux creates at `setkey`, made implicit
//! because the crypto API passes the key with every request. The
//! cache is bounded; idle sessions beyond the bound are destroyed on
//! the control queue. A service whose stateless mode is negotiated
//! takes no sessions: its key rides in each request. A request the
//! device answers with `INVSESS` (the session was lost) is retried
//! once on a fresh session.

use alloc::boxed::Box;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::future::Future;
use core::pin::Pin;
use core::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

use narf_crypto::api::CryptoError;
use narf_crypto::sha256::Sha256;
use narf_lib::sync::{shared_arc, SharedRegistryLock};
use zeroize::Zeroizing;

use super::proto::{
    self, Config, DataReq, Format, Mode, Op, ProtoError, Service, SessionPara, Status,
    SESSION_INPUT_LEN,
};

/// Which virtqueue a request goes to.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Queue {
    Ctrl,
    Data(u16),
}

/// A completed request: the device-writable area and the device's
/// used length for it.
#[derive(Debug)]
pub struct Reply {
    pub data: Zeroizing<Vec<u8>>,
    pub used: u32,
}

/// Why a transport could not complete a request.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum XportError {
    /// The device was torn down (or reset) with the request posted or
    /// before it could be.
    Dead,
    /// The device cleared `VIRTIO_CRYPTO_S_HW_READY`.
    NotReady,
    /// The request does not fit one DMA buffer / the queue.
    TooLarge,
    /// No DMA memory.
    NoMemory,
}

pub type XportFuture = Pin<Box<dyn Future<Output = Result<Reply, XportError>> + Send>>;

/// A virtio-crypto device as the engine sees it.
pub trait Transport: Send + Sync {
    /// Data queues in use.
    fn data_queues(&self) -> u16;
    /// Largest request (device-readable plus device-writable bytes)
    /// one submission carries.
    fn max_request(&self) -> usize;
    /// Post a request: `out` device-readable, `in_len` bytes
    /// device-writable. The request is on the queue when this returns
    /// (or, with the queue full, as soon as a slot frees); dropping the
    /// future abandons the result, not the request, whose buffers live
    /// until the device returns it.
    fn submit(&self, q: Queue, out: &[u8], in_len: usize) -> XportFuture;
}

/// Engine-level failure, kept apart from [`CryptoError`] until the
/// operation that saw it maps it ([`EngError::to_crypto`]).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum EngError {
    /// Session create (or destroy) answered with this status.
    Session(Status),
    /// A data request answered with this status.
    Status(Status),
    Xport(XportError),
    Proto(ProtoError),
    /// The reply was shorter than the request's device-writable area.
    Short,
}

impl From<XportError> for EngError {
    fn from(e: XportError) -> Self {
        EngError::Xport(e)
    }
}

impl From<ProtoError> for EngError {
    fn from(e: ProtoError) -> Self {
        EngError::Proto(e)
    }
}

impl EngError {
    /// The crypto-API error for this failure. `verify` selects the
    /// AKCIPHER verify reading, where a refused signature (and Linux's
    /// `-EKEYREJECTED`, `KEY_REJECTED`) is [`CryptoError::Auth`].
    ///
    /// Linux maps `ERR` and `INVSESS` to `-EINVAL`, `BADMSG` to
    /// `-EBADMSG`, anything else to `-EIO`; here `-EINVAL` splits into
    /// the key (session) and length (request) cases the API names.
    pub fn to_crypto(self, verify: bool) -> CryptoError {
        match self {
            EngError::Session(Status::Err | Status::KeyRejected) => CryptoError::BadKey,
            EngError::Session(Status::NotSupp) => CryptoError::NotFound,
            EngError::Session(_) => CryptoError::Hardware,
            EngError::Status(Status::BadMsg) => CryptoError::Auth,
            EngError::Status(Status::KeyRejected | Status::Err) if verify => CryptoError::Auth,
            EngError::Status(Status::KeyRejected) => CryptoError::BadKey,
            EngError::Status(Status::Err) => CryptoError::BadLength,
            EngError::Status(Status::NotSupp) => CryptoError::NotFound,
            EngError::Status(_) => CryptoError::Hardware,
            EngError::Xport(XportError::TooLarge) => CryptoError::BadLength,
            EngError::Xport(_) => CryptoError::Hardware,
            EngError::Proto(ProtoError::Length) => CryptoError::BadLength,
            EngError::Proto(ProtoError::Mismatch) | EngError::Short => CryptoError::Hardware,
        }
    }
}

/// Idle sessions kept per device. QEMU's builtin backend holds 256
/// sessions; the cache stays far below so other users of the device
/// (another guest driver instance after a re-probe) are not starved.
pub const MAX_CACHED_SESSIONS: usize = 32;

/// One device session. Shared memory, because the next user of the same key
/// may be in another protection domain; so it knows its key only by
/// [`Engine::key_id`], and the key stays with its owner.
struct Session {
    para: SessionPara,
    key_id: [u8; 32],
    id: u64,
    last_use: AtomicU64,
}

/// Counters, for tests and `/sys`-style introspection.
#[derive(Debug, Default)]
pub struct Stats {
    pub sessions_created: AtomicU64,
    pub sessions_destroyed: AtomicU64,
    pub requests: AtomicU64,
    pub retries: AtomicU64,
}

/// A device's request engine.
pub struct Engine {
    xport: Arc<dyn Transport>,
    pub cfg: Config,
    pub fmt: Format,
    sessions: SharedRegistryLock<Vec<Arc<Session>>>,
    /// Random prefix of what [`Engine::key_id`] hashes.
    salt: [u8; 32],
    next_queue: AtomicUsize,
    clock: AtomicU64,
    pub stats: Stats,
}

impl core::fmt::Debug for Engine {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Engine")
            .field("cfg", &self.cfg)
            .field("fmt", &self.fmt)
            .field("sessions", &self.sessions.lock().len())
            .finish_non_exhaustive()
    }
}

impl Engine {
    pub fn new(xport: Arc<dyn Transport>, cfg: Config, fmt: Format) -> Arc<Self> {
        let mut salt = [0u8; 32];
        // Without an entropy source the salt stays zero: the digest is still
        // one-way, only equal for equal keys across devices.
        let _ = narf_crypto::try_fill_random_bytes(&mut salt);
        narf_memory::debug_assert_shared(&*xport);
        shared_arc(Engine {
            xport,
            cfg,
            fmt,
            sessions: SharedRegistryLock::new(Vec::new()),
            salt,
            next_queue: AtomicUsize::new(0),
            clock: AtomicU64::new(0),
            stats: Stats::default(),
        })
    }

    /// Whether `op` (with a `key_len`-byte key, for stateless mode) is
    /// within the device's `max_size` and the transport's buffer limit.
    pub fn fits(&self, op: &Op<'_>, key_len: usize) -> bool {
        let key = if self.fmt.stateless(op.service()) {
            key_len
        } else {
            0
        };
        let vlf = op.vlf_len(key);
        // A device stating no limit is not one with room for nothing.
        let max_size = if self.cfg.max_size == 0 {
            u64::MAX
        } else {
            self.cfg.max_size
        };
        // Headers: data header plus the largest fixed-length part.
        vlf as u64 <= max_size && vlf + 256 <= self.xport.max_request()
    }

    fn pick_queue(&self) -> Queue {
        let n = self.xport.data_queues().max(1) as usize;
        Queue::Data((self.next_queue.fetch_add(1, Ordering::Relaxed) % n) as u16)
    }

    /// Create a session (`VIRTIO_CRYPTO_*_CREATE_SESSION`).
    pub async fn create_session(&self, para: &SessionPara, key: &[u8]) -> Result<u64, EngError> {
        let req = proto::ctrl_create(self.fmt, para, key);
        let rep = self
            .xport
            .submit(Queue::Ctrl, &req, SESSION_INPUT_LEN)
            .await?;
        drop(req);
        let (id, status) = proto::parse_session_input(&rep.data).ok_or(EngError::Short)?;
        if status != Status::Ok {
            return Err(EngError::Session(status));
        }
        self.stats.sessions_created.fetch_add(1, Ordering::Relaxed);
        Ok(id)
    }

    /// Destroy a session (`VIRTIO_CRYPTO_*_DESTROY_SESSION`).
    pub async fn destroy_session(&self, service: Service, id: u64) -> Result<(), EngError> {
        let req = proto::ctrl_destroy(self.fmt, service, id);
        let rep = self.xport.submit(Queue::Ctrl, &req, 1).await?;
        let status = Status::from_u32(*rep.data.first().ok_or(EngError::Short)? as u32);
        if status != Status::Ok {
            return Err(EngError::Session(status));
        }
        self.stats
            .sessions_destroyed
            .fetch_add(1, Ordering::Relaxed);
        Ok(())
    }

    /// What the session cache keeps of a key: a salted digest, enough to
    /// recognise the key when it comes back.
    fn key_id(&self, key: &[u8]) -> [u8; 32] {
        let mut h = Sha256::new();
        h.update(&self.salt);
        h.update(key);
        h.finalize()
    }

    fn cached(&self, para: &SessionPara, key_id: &[u8; 32]) -> Option<Arc<Session>> {
        let now = self.clock.fetch_add(1, Ordering::Relaxed);
        let g = self.sessions.lock();
        let s = g.iter().find(|s| s.para == *para && s.key_id == *key_id)?;
        s.last_use.store(now, Ordering::Relaxed);
        Some(Arc::clone(s))
    }

    /// Drop `s` from the cache (the device no longer knows it).
    fn forget(&self, s: &Arc<Session>) {
        self.sessions.lock().retain(|x| !Arc::ptr_eq(x, s));
    }

    /// Take every idle session out of the cache (all but `keep` of the
    /// most recently used).
    fn take_idle(&self, keep: usize) -> Vec<Arc<Session>> {
        let mut g = self.sessions.lock();
        let mut out = Vec::new();
        while g.len() > keep {
            let lru = g
                .iter()
                .enumerate()
                .filter(|(_, s)| Arc::strong_count(s) == 1)
                .min_by_key(|(_, s)| s.last_use.load(Ordering::Relaxed))
                .map(|(i, _)| i);
            match lru {
                Some(i) => out.push(g.swap_remove(i)),
                None => break,
            }
        }
        out
    }

    async fn destroy_all(&self, gone: Vec<Arc<Session>>) {
        for s in gone {
            // A refused destroy leaves a device-side session behind;
            // nothing on this side refers to it any more.
            let _ = self.destroy_session(s.para.service(), s.id).await;
        }
    }

    /// Destroy every idle cached session.
    pub async fn flush_sessions(&self) {
        let gone = self.take_idle(0);
        self.destroy_all(gone).await;
    }

    /// Sessions in the cache.
    pub fn cached_sessions(&self) -> usize {
        self.sessions.lock().len()
    }

    async fn session(&self, para: &SessionPara, key: &[u8]) -> Result<Arc<Session>, EngError> {
        let key_id = self.key_id(key);
        if let Some(s) = self.cached(para, &key_id) {
            return Ok(s);
        }
        let id = match self.create_session(para, key).await {
            // Out of device sessions: give back every idle one, retry.
            Err(EngError::Session(Status::NoSpc)) => {
                self.flush_sessions().await;
                self.create_session(para, key).await?
            }
            r => r?,
        };
        let s = shared_arc(Session {
            para: *para,
            key_id,
            id,
            last_use: AtomicU64::new(self.clock.fetch_add(1, Ordering::Relaxed)),
        });
        self.sessions.lock().push(Arc::clone(&s));
        let gone = self.take_idle(MAX_CACHED_SESSIONS);
        self.destroy_all(gone).await;
        Ok(s)
    }

    async fn data(&self, q: Queue, req: DataReq) -> Result<Reply, EngError> {
        self.stats.requests.fetch_add(1, Ordering::Relaxed);
        let in_len = req.in_len();
        let rep = self.xport.submit(q, &req.out, in_len).await?;
        drop(req);
        if rep.data.len() < in_len {
            return Err(EngError::Short);
        }
        let status = Status::from_u32(rep.data[in_len - 1] as u32);
        if status != Status::Ok {
            return Err(EngError::Status(status));
        }
        Ok(rep)
    }

    /// Run `op` in session `id` as it stands: no cache, no retry (the
    /// caller owns the session).
    pub async fn run_session(
        &self,
        id: u64,
        op: &Op<'_>,
    ) -> Result<(Zeroizing<Vec<u8>>, u32), EngError> {
        let req = proto::data_req(self.fmt, Mode::Session(id), op)?;
        let mut rep = self.data(self.pick_queue(), req).await?;
        rep.data.truncate(op.result_len());
        Ok((rep.data, rep.used))
    }

    /// Run `op` on a data queue under the session (or, stateless, the
    /// parameters) `para` keyed with `key`. Resolves to the result bytes
    /// (`op.result_len()`, without the status byte) and the device's
    /// used length.
    pub async fn run(
        &self,
        para: &SessionPara,
        key: &[u8],
        op: &Op<'_>,
    ) -> Result<(Zeroizing<Vec<u8>>, u32), EngError> {
        let q = self.pick_queue();
        let result_len = op.result_len();
        if self.fmt.stateless(op.service()) {
            let req = proto::data_req(self.fmt, Mode::Stateless { para, key }, op)?;
            let mut rep = self.data(q, req).await?;
            rep.data.truncate(result_len);
            return Ok((rep.data, rep.used));
        }
        let mut retried = false;
        loop {
            let s = self.session(para, key).await?;
            let req = proto::data_req(self.fmt, Mode::Session(s.id), op)?;
            match self.data(q, req).await {
                Err(EngError::Status(Status::InvSess)) if !retried => {
                    retried = true;
                    self.stats.retries.fetch_add(1, Ordering::Relaxed);
                    self.forget(&s);
                }
                Err(e) => return Err(e),
                Ok(mut rep) => {
                    rep.data.truncate(result_len);
                    return Ok((rep.data, rep.used));
                }
            }
        }
    }
}
