// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Related Linux source (v7.3-rc4): include/uapi/linux/virtio_crypto.h.
// Linux kernel credits: see LICENSES.md.

//! A software virtio-crypto device: the device side of §5.9.7, decoding
//! requests from the bytes the driver posts and answering with the
//! crypto API's generic implementations.
//!
//! The model implements every service and algorithm the driver can
//! register — which QEMU's builtin backend does not (it implements
//! AES-CBC sessions and, with a crypto library, RSA) — and lets a test
//! choose the feature bits (legacy, REVISION_1, stateless modes), the
//! number of data queues, session limits and `max_size`; inject
//! statuses; forget sessions; hold completions (requests stay in flight
//! until released); and die with requests in flight. It parses
//! strictly: a request whose lengths disagree is answered `ERR` and
//! counted in [`ModelStats::malformed`], so encoding mistakes in the
//! driver show up as failures rather than as lucky agreement.

use alloc::boxed::Box;
use alloc::collections::{BTreeMap, VecDeque};
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec;
use alloc::vec::Vec;
use core::future::Future;
use core::pin::Pin;
use core::sync::atomic::{AtomicU64, Ordering};
use core::task::{Context, Poll, Waker};

use narf_crypto::api::{self as api, run_sync, CryptoError, Kind};
use narf_lib::sync::IrqSafeSpinLock;
use zeroize::Zeroizing;

use super::algs::{generic_info, soft_hmac};
use super::der;
use super::engine::{Queue, Reply, Transport, XportError, XportFuture};
use super::proto::{
    self, aead, akcipher, cipher, ctrl_flf_len, data_flf_len, data_flf_stateless_len, hash, mac,
    AkPara, Config, Format, Service, SessionPara, Status, OP_AEAD_DECRYPT, OP_AEAD_ENCRYPT,
    OP_AKCIPHER_DECRYPT, OP_AKCIPHER_ENCRYPT, OP_AKCIPHER_VERIFY, OP_CIPHER_DECRYPT,
    OP_CIPHER_ENCRYPT, OP_DECRYPT, OP_ENCRYPT, OP_HASH, OP_MAC, R, SESSION_INPUT_LEN,
    SYM_OP_CIPHER, S_HW_READY,
};

/// What the model offers.
#[derive(Clone, Debug)]
pub struct ModelSpec {
    pub cfg: Config,
    /// Offered REVISION_1 / `*_STATELESS_MODE` bits (all taken).
    pub features: u64,
    pub data_queues: u16,
    pub max_sessions: usize,
    pub max_request: usize,
}

impl ModelSpec {
    /// Every service, every algorithm the driver registers plus a few
    /// it reports as unsupported, legacy request format.
    pub fn full() -> Self {
        let bits = |v: &[u32]| v.iter().fold(0u64, |m, b| m | 1 << b);
        let services = (0..5).fold(0u32, |m, s| m | 1 << s);
        ModelSpec {
            cfg: Config {
                status: S_HW_READY,
                max_dataqueues: 1,
                services,
                cipher_algos: bits(&[
                    cipher::AES_ECB,
                    cipher::AES_CBC,
                    cipher::AES_CTR,
                    cipher::AES_XTS,
                    cipher::DES3_CBC,
                ]),
                hash_algos: bits(&[
                    hash::MD5,
                    hash::SHA1,
                    hash::SHA_224,
                    hash::SHA_256,
                    hash::SHA_384,
                    hash::SHA_512,
                    hash::SHA3_224,
                    hash::SHA3_256,
                    hash::SHA3_384,
                    hash::SHA3_512,
                    hash::SHA3_SHAKE128,
                ]) as u32,
                mac_algos: bits(&[
                    mac::HMAC_MD5,
                    mac::HMAC_SHA1,
                    mac::HMAC_SHA_224,
                    mac::HMAC_SHA_256,
                    mac::HMAC_SHA_384,
                    mac::HMAC_SHA_512,
                    mac::CMAC_AES,
                    mac::XCBC_AES,
                    mac::GMAC_AES,
                    mac::CBCMAC_AES,
                ]),
                aead_algos: bits(&[aead::GCM, aead::CCM, aead::CHACHA20_POLY1305]) as u32,
                max_cipher_key_len: 64,
                max_auth_key_len: 256,
                akcipher_algos: bits(&[akcipher::RSA, akcipher::ECDSA]) as u32,
                max_size: 1 << 20,
            },
            features: 0,
            data_queues: 1,
            max_sessions: 256,
            max_request: super::device::MAX_REQUEST,
        }
    }
}

/// Counters.
#[derive(Debug, Default)]
pub struct ModelStats {
    pub ctrl: AtomicU64,
    pub data: AtomicU64,
    pub malformed: AtomicU64,
    pub created: AtomicU64,
    pub destroyed: AtomicU64,
    /// Most requests held at once.
    pub peak_held: AtomicU64,
}

struct Sess {
    para: SessionPara,
    key: Zeroizing<Vec<u8>>,
}

struct Slot {
    reply: IrqSafeSpinLock<Option<Result<Reply, XportError>>>,
    waker: IrqSafeSpinLock<Option<Waker>>,
}

impl Slot {
    fn deliver(&self, r: Result<Reply, XportError>) {
        *self.reply.lock() = Some(r);
        let w = self.waker.lock().take();
        if let Some(w) = w {
            w.wake();
        }
    }
}

struct Wait(Arc<Slot>);

impl Future for Wait {
    type Output = Result<Reply, XportError>;
    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        if let Some(r) = self.0.reply.lock().take() {
            return Poll::Ready(r);
        }
        *self.0.waker.lock() = Some(cx.waker().clone());
        match self.0.reply.lock().take() {
            Some(r) => Poll::Ready(r),
            None => Poll::Pending,
        }
    }
}

struct St {
    sessions: BTreeMap<u64, Sess>,
    next_id: u64,
    hold: bool,
    held: Vec<(Arc<Slot>, Reply)>,
    dead: bool,
    inject_data: VecDeque<Status>,
    inject_create: VecDeque<Status>,
    per_queue: Vec<u64>,
}

/// Generic drivers by algorithm, looked up once.
#[derive(Default)]
struct Generic {
    by: BTreeMap<(u32, u32), String>,
}

impl Generic {
    fn new() -> Self {
        let mut g = Generic::default();
        let mut put = |svc: Service, algo: u32, name: &str, kind: Kind| {
            if let Some(i) = generic_info(name, kind) {
                g.by.insert((svc as u32, algo), i.driver);
            }
        };
        for (algo, name) in [
            (cipher::AES_ECB, "ecb(aes)"),
            (cipher::AES_CBC, "cbc(aes)"),
            (cipher::AES_CTR, "ctr(aes)"),
            (cipher::AES_XTS, "xts(aes)"),
        ] {
            put(Service::Cipher, algo, name, Kind::Skcipher);
        }
        for (algo, name) in [
            (hash::MD5, "md5"),
            (hash::SHA1, "sha1"),
            (hash::SHA_224, "sha224"),
            (hash::SHA_256, "sha256"),
            (hash::SHA_384, "sha384"),
            (hash::SHA_512, "sha512"),
            (hash::SHA3_224, "sha3-224"),
            (hash::SHA3_256, "sha3-256"),
            (hash::SHA3_384, "sha3-384"),
            (hash::SHA3_512, "sha3-512"),
        ] {
            put(Service::Hash, algo, name, Kind::Hash);
        }
        for (algo, name) in [
            (mac::HMAC_MD5, "md5"),
            (mac::HMAC_SHA1, "sha1"),
            (mac::HMAC_SHA_224, "sha224"),
            (mac::HMAC_SHA_256, "sha256"),
            (mac::HMAC_SHA_384, "sha384"),
            (mac::HMAC_SHA_512, "sha512"),
            (mac::CMAC_AES, "cmac(aes)"),
            (mac::XCBC_AES, "xcbc(aes)"),
        ] {
            put(Service::Mac, algo, name, Kind::Hash);
        }
        put(Service::Aead, aead::GCM, "gcm(aes)", Kind::Aead);
        put(Service::Aead, aead::CCM, "ccm(aes)", Kind::Aead);
        put(
            Service::Aead,
            aead::CHACHA20_POLY1305,
            "rfc7539(chacha20,poly1305)",
            Kind::Aead,
        );
        put(Service::Akcipher, akcipher::RSA, "rsa", Kind::Akcipher);
        put(
            Service::Akcipher,
            akcipher::ECDSA,
            "ecdsa-nist-p256",
            Kind::Sig,
        );
        g
    }

    fn get(&self, svc: Service, algo: u32) -> Option<&str> {
        self.by.get(&(svc as u32, algo)).map(String::as_str)
    }
}

/// The device model.
pub struct Model {
    pub spec: ModelSpec,
    fmt: Format,
    generic: Generic,
    st: IrqSafeSpinLock<St>,
    pub stats: ModelStats,
}

impl core::fmt::Debug for Model {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Model")
            .field("spec", &self.spec)
            .field("fmt", &self.fmt)
            .field("stats", &self.stats)
            .finish_non_exhaustive()
    }
}

/// Fail a request as `status`.
type Res<T> = Result<T, Status>;

/// A MAC computed by a keyed block-cipher mode (the generic hash takes
/// the key), not by HMAC over a hash.
fn is_block_mac(algo: u32) -> bool {
    matches!(algo, mac::CMAC_AES | mac::XCBC_AES)
}

/// The crypto API's (Linux's) `ccm(aes)` IV for a device nonce of 7 to
/// 13 bytes: `L - 1`, the nonce, zero counter bytes.
fn ccm_api_iv(nonce: &[u8]) -> Option<[u8; 16]> {
    if !(7..=13).contains(&nonce.len()) {
        return None;
    }
    let mut iv = [0u8; 16];
    iv[0] = (14 - nonce.len()) as u8;
    iv[1..1 + nonce.len()].copy_from_slice(nonce);
    Some(iv)
}

/// HMAC block size of the hash a MAC algorithm names.
fn hmac_block(algo: u32) -> usize {
    match algo {
        mac::HMAC_SHA_384 | mac::HMAC_SHA_512 => 128,
        _ => 64,
    }
}

impl Model {
    pub fn new(spec: ModelSpec) -> Arc<Self> {
        let fmt = Format::from_features(spec.features);
        let per_queue = vec![0; spec.data_queues as usize];
        Arc::new(Model {
            spec,
            fmt,
            generic: Generic::new(),
            st: IrqSafeSpinLock::new(St {
                sessions: BTreeMap::new(),
                next_id: 1,
                hold: false,
                held: Vec::new(),
                dead: false,
                inject_data: VecDeque::new(),
                inject_create: VecDeque::new(),
                per_queue,
            }),
            stats: ModelStats::default(),
        })
    }

    /// The request format the driver negotiates with this model.
    pub fn format(&self) -> Format {
        self.fmt
    }

    /// Hold completions (until [`Model::release`]).
    pub fn set_hold(&self, on: bool) {
        self.st.lock().hold = on;
        if !on {
            self.release();
        }
    }

    /// Complete every held request; returns how many.
    pub fn release(&self) -> usize {
        let held: Vec<(Arc<Slot>, Reply)> = core::mem::take(&mut self.st.lock().held);
        let n = held.len();
        for (slot, reply) in held {
            slot.deliver(Ok(reply));
        }
        n
    }

    /// Requests currently held.
    pub fn held(&self) -> usize {
        self.st.lock().held.len()
    }

    /// Die: fail what is held, refuse everything after.
    pub fn kill(&self) {
        let held = {
            let mut st = self.st.lock();
            st.dead = true;
            st.sessions.clear();
            core::mem::take(&mut st.held)
        };
        for (slot, _) in held {
            slot.deliver(Err(XportError::Dead));
        }
    }

    /// Answer the next data requests with these statuses instead.
    pub fn inject_data(&self, s: Status) {
        self.st.lock().inject_data.push_back(s);
    }

    /// Answer the next session creates with these statuses instead.
    pub fn inject_create(&self, s: Status) {
        self.st.lock().inject_create.push_back(s);
    }

    /// Lose every session (the driver sees `INVSESS`).
    pub fn forget_sessions(&self) {
        self.st.lock().sessions.clear();
    }

    pub fn sessions(&self) -> usize {
        self.st.lock().sessions.len()
    }

    /// Data requests seen per queue.
    pub fn per_queue(&self) -> Vec<u64> {
        self.st.lock().per_queue.clone()
    }

    fn bad<T>(&self) -> Res<T> {
        self.stats.malformed.fetch_add(1, Ordering::Relaxed);
        Err(Status::Err)
    }

    // ── control queue ──

    fn ctrl(&self, out: &[u8], in_len: usize) -> Vec<u8> {
        self.stats.ctrl.fetch_add(1, Ordering::Relaxed);
        let mut r = R::new(out);
        let (Some(opcode), Some(algo), Some(_flag), Some(_rsvd)) =
            (r.u32(), r.u32(), r.u32(), r.u32())
        else {
            self.stats.malformed.fetch_add(1, Ordering::Relaxed);
            return vec![Status::Err.raw() as u8; in_len];
        };
        let Some(service) = Service::from_u32(opcode >> 8) else {
            self.stats.malformed.fetch_add(1, Ordering::Relaxed);
            return vec![Status::Err.raw() as u8; in_len];
        };
        if opcode == service.destroy_opcode() {
            let st = self.destroy(&mut r, opcode);
            if in_len != 1 {
                self.stats.malformed.fetch_add(1, Ordering::Relaxed);
            }
            let mut v = vec![0u8; in_len];
            if let Some(b) = v.last_mut() {
                *b = st.raw() as u8;
            }
            return v;
        }
        let mut v = vec![0u8; in_len];
        let (id, status) = match self.create(&mut r, service, opcode, algo) {
            Ok(id) => (id, Status::Ok),
            Err(s) => (0, s),
        };
        if in_len == SESSION_INPUT_LEN {
            v[..8].copy_from_slice(&id.to_le_bytes());
            v[8..12].copy_from_slice(&status.raw().to_le_bytes());
        } else {
            self.stats.malformed.fetch_add(1, Ordering::Relaxed);
        }
        v
    }

    fn destroy(&self, r: &mut R<'_>, opcode: u32) -> Status {
        let Some(flf) = ctrl_flf_len(self.fmt, opcode) else {
            return Status::Err;
        };
        let Some(id) = r.u64() else {
            return Status::Err;
        };
        if r.seek(proto::CTRL_HDR_LEN, flf).is_none() || r.rest() != 0 {
            self.stats.malformed.fetch_add(1, Ordering::Relaxed);
            return Status::Err;
        }
        if self.st.lock().sessions.remove(&id).is_some() {
            self.stats.destroyed.fetch_add(1, Ordering::Relaxed);
            Status::Ok
        } else {
            Status::Err
        }
    }

    fn create(&self, r: &mut R<'_>, service: Service, opcode: u32, algo: u32) -> Res<u64> {
        if opcode != service.create_opcode() {
            return self.bad();
        }
        let Some(flf) = ctrl_flf_len(self.fmt, opcode) else {
            return self.bad();
        };
        let start = proto::CTRL_HDR_LEN;
        let f = |o: Option<u32>| o.ok_or(Status::Err);
        let (para, key_len) = match service {
            Service::Cipher => {
                let (a, klen, op, _) = (f(r.u32())?, f(r.u32())?, f(r.u32())?, f(r.u32())?);
                r.seek(start, 48).ok_or(Status::Err)?;
                let op_type = f(r.u32())?;
                if op_type != SYM_OP_CIPHER || a != algo {
                    return self.bad();
                }
                (SessionPara::Cipher { algo, op }, klen)
            }
            Service::Hash => {
                let (a, result_len) = (f(r.u32())?, f(r.u32())?);
                if a != algo {
                    return self.bad();
                }
                (SessionPara::Hash { algo, result_len }, 0)
            }
            Service::Mac => {
                let (a, result_len, klen) = (f(r.u32())?, f(r.u32())?, f(r.u32())?);
                if a != algo {
                    return self.bad();
                }
                (SessionPara::Mac { algo, result_len }, klen)
            }
            Service::Aead => {
                let (a, klen, tag_len, aad_len, op) = (
                    f(r.u32())?,
                    f(r.u32())?,
                    f(r.u32())?,
                    f(r.u32())?,
                    f(r.u32())?,
                );
                if a != algo {
                    return self.bad();
                }
                (
                    SessionPara::Aead {
                        algo,
                        tag_len,
                        aad_len,
                        op,
                    },
                    klen,
                )
            }
            Service::Akcipher => {
                let (a, key_type, klen) = (f(r.u32())?, f(r.u32())?, f(r.u32())?);
                let p0 = f(r.u32())?;
                let p1 = f(r.u32())?;
                if a != algo {
                    return self.bad();
                }
                let para = if algo == akcipher::ECDSA {
                    AkPara::Ecdsa { curve: p0 }
                } else {
                    AkPara::Rsa {
                        padding: p0,
                        hash: p1,
                    }
                };
                (
                    SessionPara::Akcipher {
                        algo,
                        key_type,
                        para,
                    },
                    klen,
                )
            }
        };
        if r.seek(start, flf).is_none() {
            return self.bad();
        }
        let Some(key) = r.bytes(key_len as usize) else {
            return self.bad();
        };
        if r.rest() != 0 {
            return self.bad();
        }
        if let Some(s) = self.st.lock().inject_create.pop_front() {
            return Err(s);
        }
        if !self.spec.cfg.has(service, algo) {
            return Err(Status::NotSupp);
        }
        self.check_key(&para, key)?;
        let mut st = self.st.lock();
        if st.dead {
            return Err(Status::Err);
        }
        if st.sessions.len() >= self.spec.max_sessions {
            return Err(Status::NoSpc);
        }
        let id = st.next_id;
        st.next_id += 1;
        st.sessions.insert(
            id,
            Sess {
                para,
                key: Zeroizing::new(key.to_vec()),
            },
        );
        self.stats.created.fetch_add(1, Ordering::Relaxed);
        Ok(id)
    }

    /// Key checks a device makes at session creation.
    fn check_key(&self, para: &SessionPara, key: &[u8]) -> Res<()> {
        let c = &self.spec.cfg;
        match *para {
            SessionPara::Cipher { algo, op } => {
                if key.len() > c.max_cipher_key_len as usize
                    || !matches!(op, OP_ENCRYPT | OP_DECRYPT)
                {
                    return Err(Status::Err);
                }
                let g = self
                    .generic
                    .get(Service::Cipher, algo)
                    .ok_or(Status::NotSupp)?;
                let mut t = api::alloc_skcipher_driver(g).map_err(|_| Status::NotSupp)?;
                t.setkey(key).map_err(|_| Status::Err)
            }
            SessionPara::Hash { .. } => Ok(()),
            SessionPara::Mac { algo, .. } => {
                if key.len() > c.max_auth_key_len as usize {
                    return Err(Status::Err);
                }
                if is_block_mac(algo) {
                    let g = self
                        .generic
                        .get(Service::Mac, algo)
                        .ok_or(Status::NotSupp)?;
                    let mut t = api::alloc_hash_driver(g).map_err(|_| Status::NotSupp)?;
                    return t.setkey(key).map_err(|_| Status::Err);
                }
                Ok(())
            }
            SessionPara::Aead { algo, op, .. } => {
                if key.len() > c.max_cipher_key_len as usize
                    || !matches!(op, OP_ENCRYPT | OP_DECRYPT)
                {
                    return Err(Status::Err);
                }
                let g = self
                    .generic
                    .get(Service::Aead, algo)
                    .ok_or(Status::NotSupp)?;
                let mut t = api::alloc_aead_driver(g).map_err(|_| Status::NotSupp)?;
                t.setkey(key).map_err(|_| Status::Err)
            }
            SessionPara::Akcipher {
                algo,
                key_type,
                para,
            } => match (algo, para) {
                (akcipher::RSA, AkPara::Rsa { padding, .. }) => {
                    let private = key_type == akcipher::KEY_TYPE_PRIVATE;
                    if padding != akcipher::RSA_RAW_PADDING
                        || der::rsa_modulus_len(key, private).is_none()
                    {
                        return Err(Status::Err);
                    }
                    Ok(())
                }
                (akcipher::ECDSA, AkPara::Ecdsa { curve }) => {
                    if curve != akcipher::CURVE_NIST_P256
                        || key_type != akcipher::KEY_TYPE_PUBLIC
                        || key.len() != 65
                    {
                        return Err(Status::Err);
                    }
                    Ok(())
                }
                _ => Err(Status::Err),
            },
        }
    }

    // ── data queues ──

    fn data(&self, q: u16, out: &[u8], in_len: usize) -> (Vec<u8>, u32) {
        self.stats.data.fetch_add(1, Ordering::Relaxed);
        if let Some(c) = self.st.lock().per_queue.get_mut(q as usize) {
            *c += 1;
        }
        let mut v = vec![0u8; in_len];
        if in_len == 0 {
            self.stats.malformed.fetch_add(1, Ordering::Relaxed);
            return (v, 0);
        }
        let (status, written) = match self.data_op(out, in_len - 1) {
            Ok(res) => {
                let n = res.len().min(in_len - 1);
                v[..n].copy_from_slice(&res[..n]);
                (Status::Ok, n)
            }
            Err(s) => (s, 0),
        };
        let status = self.st.lock().inject_data.pop_front().unwrap_or(status);
        v[in_len - 1] = status.raw() as u8;
        (v, (written + 1) as u32)
    }

    fn data_op(&self, out: &[u8], dst_room: usize) -> Res<Zeroizing<Vec<u8>>> {
        let start = proto::DATA_HDR_LEN;
        let at = |o: usize| proto_u32(out, o).ok_or(Status::Err);
        let opcode = at(0)?;
        let algo = at(4)?;
        let session_id = proto_u64(out, 8).ok_or(Status::Err)?;
        let flag = at(16)?;
        let service = Service::from_u32(opcode >> 8).ok_or(Status::Err)?;
        let stateless = self.fmt.stateless(service);
        // This model takes only stateless requests for a service whose
        // stateless mode is negotiated (flag zero), session requests
        // otherwise (flag zero too: the flag is defined for the former).
        if flag != 0 {
            return self.bad();
        }
        let g = |o: usize| at(start + o).map(|v| v as usize);
        let (para, key, lens, vlf) = if stateless {
            let flf = data_flf_stateless_len(service);
            if g(0)? as u32 != algo {
                return self.bad();
            }
            let (para, key_len, lens) = match service {
                Service::Cipher => {
                    if g(72)? as u32 != SYM_OP_CIPHER {
                        return self.bad();
                    }
                    let para = SessionPara::Cipher {
                        algo,
                        op: g(8)? as u32,
                    };
                    (para, g(4)?, Lens::new(g(12)?, 0, g(16)?, g(20)?, 0))
                }
                Service::Hash => {
                    let para = SessionPara::Hash {
                        algo,
                        result_len: g(8)? as u32,
                    };
                    (para, 0, Lens::new(0, 0, g(4)?, g(8)?, 0))
                }
                Service::Mac => {
                    let para = SessionPara::Mac {
                        algo,
                        result_len: g(12)? as u32,
                    };
                    (para, g(4)?, Lens::new(0, 0, g(8)?, g(12)?, 0))
                }
                Service::Aead => {
                    let para = SessionPara::Aead {
                        algo,
                        tag_len: g(16)? as u32,
                        aad_len: g(20)? as u32,
                        op: g(8)? as u32,
                    };
                    (
                        para,
                        g(4)?,
                        Lens::new(g(12)?, g(20)?, g(24)?, g(28)?, g(16)?),
                    )
                }
                Service::Akcipher => {
                    let (p0, p1) = (g(12)? as u32, g(16)? as u32);
                    let para = SessionPara::Akcipher {
                        algo,
                        key_type: g(4)? as u32,
                        para: if algo == akcipher::ECDSA {
                            AkPara::Ecdsa { curve: p0 }
                        } else {
                            AkPara::Rsa {
                                padding: p0,
                                hash: p1,
                            }
                        },
                    };
                    (para, g(8)?, Lens::new(0, 0, g(20)?, g(24)?, 0))
                }
            };
            let key = out
                .get(start + flf..start + flf + key_len)
                .ok_or(Status::Err)?;
            self.check_key(&para, key)?;
            (para, Zeroizing::new(key.to_vec()), lens, flf + key_len)
        } else {
            let flf = data_flf_len(self.fmt, opcode).ok_or(Status::Err)?;
            let (para, key) = {
                let st = self.st.lock();
                let s = st.sessions.get(&session_id).ok_or(Status::InvSess)?;
                (s.para, Zeroizing::new(s.key.to_vec()))
            };
            if para.service() != service || para.algo() != algo {
                return self.bad();
            }
            let lens = match service {
                Service::Cipher => {
                    if g(40)? as u32 != SYM_OP_CIPHER {
                        return self.bad();
                    }
                    Lens::new(g(0)?, 0, g(4)?, g(8)?, 0)
                }
                Service::Hash | Service::Mac | Service::Akcipher => {
                    Lens::new(0, 0, g(0)?, g(4)?, 0)
                }
                Service::Aead => Lens::new(g(0)?, g(4)?, g(8)?, g(12)?, g(16)?),
            };
            (para, key, lens, flf)
        };
        let mut r = R::new(out);
        r.seek(0, start + vlf).ok_or(Status::Err)?;
        match para {
            SessionPara::Cipher { algo, op } => {
                let encrypt = match opcode {
                    OP_CIPHER_ENCRYPT => true,
                    OP_CIPHER_DECRYPT => false,
                    _ => return self.bad(),
                };
                if encrypt != (op == OP_ENCRYPT) || lens.src != lens.dst || dst_room != lens.dst {
                    return self.bad();
                }
                let iv = r.bytes(lens.iv).ok_or(Status::Err)?;
                let src = r.bytes(lens.src).ok_or(Status::Err)?;
                if r.rest() != 0 {
                    return self.bad();
                }
                let g = self
                    .generic
                    .get(Service::Cipher, algo)
                    .ok_or(Status::NotSupp)?;
                let mut t = api::alloc_skcipher_driver(g).map_err(|_| Status::NotSupp)?;
                t.setkey(&key).map_err(|_| Status::Err)?;
                let res = if encrypt {
                    t.encrypt_sync(iv, src)
                } else {
                    t.decrypt_sync(iv, src)
                };
                res.map(Zeroizing::new).map_err(|_| Status::Err)
            }
            SessionPara::Hash { algo, result_len } | SessionPara::Mac { algo, result_len } => {
                let want = if service == Service::Hash {
                    OP_HASH
                } else {
                    OP_MAC
                };
                if opcode != want || lens.dst != dst_room || lens.dst != result_len as usize {
                    return self.bad();
                }
                let src = r.bytes(lens.src).ok_or(Status::Err)?;
                if r.rest() != 0 {
                    return self.bad();
                }
                let g = self.generic.get(service, algo).ok_or(Status::NotSupp)?;
                let d = if service == Service::Hash {
                    let t = api::alloc_hash_driver(g).map_err(|_| Status::NotSupp)?;
                    t.digest_sync(src).map_err(|_| Status::Err)?
                } else if is_block_mac(algo) {
                    let mut t = api::alloc_hash_driver(g).map_err(|_| Status::NotSupp)?;
                    t.setkey(&key).map_err(|_| Status::Err)?;
                    t.digest_sync(src).map_err(|_| Status::Err)?
                } else {
                    let fut = soft_hmac(
                        String::from(g),
                        hmac_block(algo),
                        Zeroizing::new(key.to_vec()),
                        src.to_vec(),
                    );
                    run_sync(Box::pin(fut)).map_err(|_| Status::Err)?
                };
                if d.len() != lens.dst {
                    return Err(Status::Err);
                }
                Ok(Zeroizing::new(d))
            }
            SessionPara::Aead {
                algo,
                tag_len,
                aad_len,
                op,
            } => {
                let encrypt = match opcode {
                    OP_AEAD_ENCRYPT => true,
                    OP_AEAD_DECRYPT => false,
                    _ => return self.bad(),
                };
                let lens_ok = if encrypt {
                    lens.dst == lens.src + lens.tag
                } else {
                    lens.src >= lens.tag && lens.dst == lens.src - lens.tag
                };
                if encrypt != (op == OP_ENCRYPT)
                    || !lens_ok
                    || dst_room != lens.dst
                    || lens.tag != tag_len as usize
                    || lens.aad != aad_len as usize
                {
                    return self.bad();
                }
                let iv = r.bytes(lens.iv).ok_or(Status::Err)?;
                let src = r.bytes(lens.src).ok_or(Status::Err)?;
                let aad = r.bytes(lens.aad).ok_or(Status::Err)?;
                if r.rest() != 0 {
                    return self.bad();
                }
                let ccm_iv;
                let iv = if algo == aead::CCM {
                    ccm_iv = ccm_api_iv(iv).ok_or(Status::Err)?;
                    &ccm_iv[..]
                } else {
                    iv
                };
                let g = self
                    .generic
                    .get(Service::Aead, algo)
                    .ok_or(Status::NotSupp)?;
                let mut t = api::alloc_aead_driver(g).map_err(|_| Status::NotSupp)?;
                t.setkey(&key).map_err(|_| Status::Err)?;
                t.set_tag_len(lens.tag).map_err(|_| Status::Err)?;
                let res = if encrypt {
                    t.seal_sync(iv, aad, src)
                } else {
                    t.open_sync(iv, aad, src)
                };
                match res {
                    Ok(v) => Ok(Zeroizing::new(v)),
                    Err(CryptoError::Auth) => Err(Status::BadMsg),
                    Err(_) => Err(Status::Err),
                }
            }
            SessionPara::Akcipher { algo, key_type, .. } => match (algo, opcode) {
                (akcipher::ECDSA, OP_AKCIPHER_VERIFY) => {
                    // §5.9.7.8: the signature, then the signed digest.
                    let sig = r.bytes(lens.src).ok_or(Status::Err)?;
                    let digest = r.bytes(lens.dst).ok_or(Status::Err)?;
                    if r.rest() != 0 || dst_room != 0 {
                        return self.bad();
                    }
                    let Some(raw) = der::ecdsa_sig_raw(sig, 32) else {
                        return Err(Status::KeyRejected);
                    };
                    let g = self
                        .generic
                        .get(Service::Akcipher, algo)
                        .ok_or(Status::NotSupp)?;
                    let mut t = api::alloc_sig_driver(g).map_err(|_| Status::NotSupp)?;
                    t.set_pub_key(&key);
                    t.verify_sync(digest, &raw)
                        .map(|()| Zeroizing::new(Vec::new()))
                        .map_err(|_| Status::KeyRejected)
                }
                (akcipher::RSA, OP_AKCIPHER_ENCRYPT | OP_AKCIPHER_DECRYPT) => {
                    let private = opcode == OP_AKCIPHER_DECRYPT;
                    let want = if private {
                        akcipher::KEY_TYPE_PRIVATE
                    } else {
                        akcipher::KEY_TYPE_PUBLIC
                    };
                    let src = r.bytes(lens.src).ok_or(Status::Err)?;
                    if r.rest() != 0 || dst_room != lens.dst || key_type != want {
                        return self.bad();
                    }
                    let g = self
                        .generic
                        .get(Service::Akcipher, algo)
                        .ok_or(Status::NotSupp)?;
                    let mut t = api::alloc_akcipher_driver(g).map_err(|_| Status::NotSupp)?;
                    let res = if private {
                        t.set_priv_key(&key);
                        run_sync(t.decrypt(src.to_vec()))
                    } else {
                        t.set_pub_key(&key);
                        run_sync(t.encrypt(src.to_vec()))
                    };
                    res.map(Zeroizing::new).map_err(|_| Status::Err)
                }
                _ => Err(Status::NotSupp),
            },
        }
    }
}

/// A data request's lengths, whichever layout carried them.
#[derive(Copy, Clone, Debug)]
struct Lens {
    iv: usize,
    aad: usize,
    src: usize,
    dst: usize,
    tag: usize,
}

impl Lens {
    fn new(iv: usize, aad: usize, src: usize, dst: usize, tag: usize) -> Self {
        Lens {
            iv,
            aad,
            src,
            dst,
            tag,
        }
    }
}

fn proto_u32(b: &[u8], at: usize) -> Option<u32> {
    let w = b.get(at..at + 4)?;
    Some(u32::from_le_bytes([w[0], w[1], w[2], w[3]]))
}

fn proto_u64(b: &[u8], at: usize) -> Option<u64> {
    let lo = proto_u32(b, at)? as u64;
    let hi = proto_u32(b, at + 4)? as u64;
    Some(lo | hi << 32)
}

impl Transport for Model {
    fn data_queues(&self) -> u16 {
        self.spec.data_queues
    }

    fn max_request(&self) -> usize {
        self.spec.max_request
    }

    fn submit(&self, q: Queue, out: &[u8], in_len: usize) -> XportFuture {
        if self.st.lock().dead {
            return Box::pin(core::future::ready(Err(XportError::Dead)));
        }
        if out.len() + in_len > self.spec.max_request {
            return Box::pin(core::future::ready(Err(XportError::TooLarge)));
        }
        let (data, used) = match q {
            Queue::Ctrl => {
                let v = self.ctrl(out, in_len);
                let n = v.len() as u32;
                (v, n)
            }
            Queue::Data(i) if i < self.spec.data_queues => self.data(i, out, in_len),
            Queue::Data(_) => return Box::pin(core::future::ready(Err(XportError::Dead))),
        };
        let reply = Reply {
            data: Zeroizing::new(data),
            used,
        };
        let mut st = self.st.lock();
        if !st.hold {
            return Box::pin(core::future::ready(Ok(reply)));
        }
        let slot = Arc::new(Slot {
            reply: IrqSafeSpinLock::new(None),
            waker: IrqSafeSpinLock::new(None),
        });
        st.held.push((Arc::clone(&slot), reply));
        let n = st.held.len() as u64;
        drop(st);
        self.stats.peak_held.fetch_max(n, Ordering::Relaxed);
        Box::pin(Wait(slot))
    }
}
