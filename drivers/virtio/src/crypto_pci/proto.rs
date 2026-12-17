// SPDX-License-Identifier: GPL-2.0-or-later AND BSD-3-Clause
// SPDX-FileCopyrightText: NARF contributors
// Linux sources for portions of this file:
// - include/uapi/linux/virtio_crypto.h (BSD-3-Clause; the header carries
//   no copyright line, its licence text names IBM)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.3-rc4/include/uapi/linux/virtio_crypto.h
//   Original authors: Gonglei, Huawei Technologies (virtio-crypto, 2016;
//   drivers/crypto/virtio/virtio_crypto_core.c "Copyright 2016 HUAWEI
//   TECHNOLOGIES CO., LTD." and MAINTAINERS); zhenwei pi, Bytedance (the
//   akcipher service, 2022; virtio_crypto_akcipher_algs.c "Copyright 2022
//   Bytedance CO., LTD.")
//   Taken from it: the AKCIPHER algorithm numbering (`DSA = 2`,
//   `ECDSA = 3`); the rest of the wire format follows the VirtIO 1.2
//   specification and the 1.3 committee draft.
// Modified for NARF. Attribution updated 2026-12-15.
// Related Linux source (v7.3-rc4): include/uapi/linux/virtio_crypto.h,
// drivers/crypto/virtio/virtio_crypto_skcipher_algs.c,
// drivers/crypto/virtio/virtio_crypto_akcipher_algs.c.
// Linux kernel credits: see LICENSES.md.

//! virtio-crypto wire format (VirtIO 1.2 §5.9; the AKCIPHER service and
//! its stateless mode are from the VirtIO 1.3 draft, §5.9.4.5 and
//! §5.9.7.8).
//!
//! Every request is a device-readable byte stream — a general header,
//! the opcode's fixed-length fields (`flf`), its variable-length fields
//! (`vlf`) — followed by a device-writable area. The fixed-length part
//! has two encodings:
//!
//! - **legacy** (no `VIRTIO_CRYPTO_F_REVISION_1`): padded to 56 bytes on
//!   the control queue and 48 bytes on a data queue, the layout Linux's
//!   `struct virtio_crypto_op_ctrl_req` / `virtio_crypto_op_data_req`
//!   send and the one QEMU's device parses;
//! - **revision 1**: exactly the size of the opcode's structure.
//!
//! A service whose `*_STATELESS_MODE` feature is negotiated takes
//! stateless requests instead: the session parameters and key ride in
//! each request and no session exists. The builders here produce both
//! modes; which one a request uses is the engine's choice.
//!
//! The device-writable area of a data request is the result bytes
//! followed by one status byte; of a session create, the 16-byte
//! `virtio_crypto_create_session_input`; of a destroy, one status byte.

use alloc::vec::Vec;

use zeroize::Zeroizing;

/// PCI device id of a modern (VirtIO 1.0+) crypto device (0x1040 + 20).
pub const VIRTIO_CRYPTO_PCI_DEVICE: u16 = 0x1054;

// ── Feature bits (§5.9.3) ───────────────────────────────────────────

pub const F_REVISION_1: u64 = 0;
pub const F_CIPHER_STATELESS_MODE: u64 = 1;
pub const F_HASH_STATELESS_MODE: u64 = 2;
pub const F_MAC_STATELESS_MODE: u64 = 3;
pub const F_AEAD_STATELESS_MODE: u64 = 4;
/// VirtIO 1.3 draft.
pub const F_AKCIPHER_STATELESS_MODE: u64 = 5;

/// Crypto services (§5.9.4): bit numbers in `crypto_services` and the
/// high byte of every opcode.
#[repr(u32)]
#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Service {
    Cipher = 0,
    Hash = 1,
    Mac = 2,
    Aead = 3,
    Akcipher = 4,
}

impl Service {
    pub const ALL: [Service; 5] = [
        Service::Cipher,
        Service::Hash,
        Service::Mac,
        Service::Aead,
        Service::Akcipher,
    ];

    /// The `*_STATELESS_MODE` feature bit for this service.
    pub const fn stateless_feature(self) -> u64 {
        1 + self as u64
    }

    /// `VIRTIO_CRYPTO_*_CREATE_SESSION`.
    pub const fn create_opcode(self) -> u32 {
        match self {
            Service::Akcipher => opcode(Service::Akcipher, 0x04),
            s => opcode(s, 0x02),
        }
    }

    /// `VIRTIO_CRYPTO_*_DESTROY_SESSION`.
    pub const fn destroy_opcode(self) -> u32 {
        match self {
            Service::Akcipher => opcode(Service::Akcipher, 0x05),
            s => opcode(s, 0x03),
        }
    }

    pub fn from_u32(v: u32) -> Option<Self> {
        Self::ALL.into_iter().find(|s| *s as u32 == v)
    }
}

/// `VIRTIO_CRYPTO_OPCODE(service, op)`.
pub const fn opcode(service: Service, op: u32) -> u32 {
    ((service as u32) << 8) | op
}

// Data-queue opcodes (§5.9.7.3).
pub const OP_CIPHER_ENCRYPT: u32 = opcode(Service::Cipher, 0x00);
pub const OP_CIPHER_DECRYPT: u32 = opcode(Service::Cipher, 0x01);
pub const OP_HASH: u32 = opcode(Service::Hash, 0x00);
pub const OP_MAC: u32 = opcode(Service::Mac, 0x00);
pub const OP_AEAD_ENCRYPT: u32 = opcode(Service::Aead, 0x00);
pub const OP_AEAD_DECRYPT: u32 = opcode(Service::Aead, 0x01);
pub const OP_AKCIPHER_ENCRYPT: u32 = opcode(Service::Akcipher, 0x00);
pub const OP_AKCIPHER_DECRYPT: u32 = opcode(Service::Akcipher, 0x01);
pub const OP_AKCIPHER_SIGN: u32 = opcode(Service::Akcipher, 0x02);
pub const OP_AKCIPHER_VERIFY: u32 = opcode(Service::Akcipher, 0x03);

/// CIPHER algorithms (§5.9.4.1): bit numbers in `cipher_algo_{l,h}`
/// and values in requests.
pub mod cipher {
    pub const ARC4: u32 = 1;
    pub const AES_ECB: u32 = 2;
    pub const AES_CBC: u32 = 3;
    pub const AES_CTR: u32 = 4;
    pub const DES_ECB: u32 = 5;
    pub const DES_CBC: u32 = 6;
    pub const DES3_ECB: u32 = 7;
    pub const DES3_CBC: u32 = 8;
    pub const DES3_CTR: u32 = 9;
    pub const KASUMI_F8: u32 = 10;
    pub const SNOW3G_UEA2: u32 = 11;
    pub const AES_F8: u32 = 12;
    pub const AES_XTS: u32 = 13;
    pub const ZUC_EEA3: u32 = 14;
}

/// HASH algorithms (§5.9.4.2).
pub mod hash {
    pub const MD5: u32 = 1;
    pub const SHA1: u32 = 2;
    pub const SHA_224: u32 = 3;
    pub const SHA_256: u32 = 4;
    pub const SHA_384: u32 = 5;
    pub const SHA_512: u32 = 6;
    pub const SHA3_224: u32 = 7;
    pub const SHA3_256: u32 = 8;
    pub const SHA3_384: u32 = 9;
    pub const SHA3_512: u32 = 10;
    pub const SHA3_SHAKE128: u32 = 11;
    pub const SHA3_SHAKE256: u32 = 12;
}

/// MAC algorithms (§5.9.4.3).
pub mod mac {
    pub const HMAC_MD5: u32 = 1;
    pub const HMAC_SHA1: u32 = 2;
    pub const HMAC_SHA_224: u32 = 3;
    pub const HMAC_SHA_256: u32 = 4;
    pub const HMAC_SHA_384: u32 = 5;
    pub const HMAC_SHA_512: u32 = 6;
    pub const CMAC_3DES: u32 = 25;
    pub const CMAC_AES: u32 = 26;
    pub const KASUMI_F9: u32 = 27;
    pub const SNOW3G_UIA2: u32 = 28;
    pub const GMAC_AES: u32 = 41;
    pub const GMAC_TWOFISH: u32 = 42;
    pub const CBCMAC_AES: u32 = 49;
    pub const CBCMAC_KASUMI_F9: u32 = 50;
    pub const XCBC_AES: u32 = 53;
    pub const ZUC_EIA3: u32 = 54;
}

/// AEAD algorithms (§5.9.4.4).
pub mod aead {
    pub const GCM: u32 = 1;
    pub const CCM: u32 = 2;
    pub const CHACHA20_POLY1305: u32 = 3;
}

/// AKCIPHER algorithms and parameters (VirtIO 1.3 draft §5.9.4.5,
/// §5.9.7.2.1.5).
///
/// The numbering follows Linux's `include/uapi/linux/virtio_crypto.h`
/// (and QEMU's copy of it): `DSA = 2`, `ECDSA = 3`. The 1.3 committee
/// draft dropped DSA and lists `ECDSA = 2`; the deployed headers are
/// what devices are built against, so this driver reads bit 3 as ECDSA
/// and never treats bit 2 as anything.
pub mod akcipher {
    pub const RSA: u32 = 1;
    pub const DSA: u32 = 2;
    pub const ECDSA: u32 = 3;

    pub const KEY_TYPE_PUBLIC: u32 = 1;
    pub const KEY_TYPE_PRIVATE: u32 = 2;

    pub const RSA_RAW_PADDING: u32 = 0;
    pub const RSA_PKCS1_PADDING: u32 = 1;
    pub const RSA_NO_HASH: u32 = 0;
    pub const RSA_SHA1: u32 = 5;

    pub const CURVE_NIST_P256: u32 = 3;
}

/// `virtio_crypto_cipher_session_flf.op` / AEAD `op`.
pub const OP_ENCRYPT: u32 = 1;
pub const OP_DECRYPT: u32 = 2;
/// `VIRTIO_CRYPTO_SYM_OP_CIPHER`.
pub const SYM_OP_CIPHER: u32 = 1;
/// `VIRTIO_CRYPTO_FLAG_SESSION_MODE` in the data header's `flag`.
pub const FLAG_SESSION_MODE: u32 = 1;

/// Operation status (§5.9.7.1; `KEY_REJECTED` is Linux's name for the
/// 1.3 draft's failed-verification status).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Status {
    Ok,
    Err,
    BadMsg,
    NotSupp,
    InvSess,
    NoSpc,
    KeyRejected,
    Unknown(u32),
}

impl Status {
    pub fn from_u32(v: u32) -> Self {
        match v {
            0 => Status::Ok,
            1 => Status::Err,
            2 => Status::BadMsg,
            3 => Status::NotSupp,
            4 => Status::InvSess,
            5 => Status::NoSpc,
            6 => Status::KeyRejected,
            v => Status::Unknown(v),
        }
    }

    pub fn raw(self) -> u32 {
        match self {
            Status::Ok => 0,
            Status::Err => 1,
            Status::BadMsg => 2,
            Status::NotSupp => 3,
            Status::InvSess => 4,
            Status::NoSpc => 5,
            Status::KeyRejected => 6,
            Status::Unknown(v) => v,
        }
    }
}

/// `VIRTIO_CRYPTO_S_HW_READY`.
pub const S_HW_READY: u32 = 1;

/// `struct virtio_crypto_config` offsets (§5.9.5).
pub mod cfg {
    pub const STATUS: u64 = 0;
    pub const MAX_DATAQUEUES: u64 = 4;
    pub const CRYPTO_SERVICES: u64 = 8;
    pub const CIPHER_ALGO_L: u64 = 12;
    pub const CIPHER_ALGO_H: u64 = 16;
    pub const HASH_ALGO: u64 = 20;
    pub const MAC_ALGO_L: u64 = 24;
    pub const MAC_ALGO_H: u64 = 28;
    pub const AEAD_ALGO: u64 = 32;
    pub const MAX_CIPHER_KEY_LEN: u64 = 36;
    pub const MAX_AUTH_KEY_LEN: u64 = 40;
    /// `reserved` in VirtIO 1.2; the AKCIPHER mask in the 1.3 draft.
    pub const AKCIPHER_ALGO: u64 = 44;
    pub const MAX_SIZE: u64 = 48;
    pub const LEN: u64 = 56;
}

/// The device configuration, as read at probe.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct Config {
    pub status: u32,
    pub max_dataqueues: u32,
    pub services: u32,
    pub cipher_algos: u64,
    pub hash_algos: u32,
    pub mac_algos: u64,
    pub aead_algos: u32,
    pub max_cipher_key_len: u32,
    pub max_auth_key_len: u32,
    pub akcipher_algos: u32,
    pub max_size: u64,
}

impl Config {
    /// Whether `service` is offered.
    pub fn offers(&self, service: Service) -> bool {
        self.services & (1 << service as u32) != 0
    }

    /// Whether `service` is offered with algorithm `algo` in its mask.
    /// An algorithm number outside the mask's width is not offered.
    pub fn has(&self, service: Service, algo: u32) -> bool {
        if !self.offers(service) {
            return false;
        }
        let bit = |mask: u64, width: u32| algo < width && mask & (1u64 << algo) != 0;
        match service {
            Service::Cipher => bit(self.cipher_algos, 64),
            Service::Hash => bit(self.hash_algos as u64, 32),
            Service::Mac => bit(self.mac_algos, 64),
            Service::Aead => bit(self.aead_algos as u64, 32),
            Service::Akcipher => bit(self.akcipher_algos as u64, 32),
        }
    }

    /// Parse the 56-byte configuration space image.
    pub fn parse(b: &[u8; cfg::LEN as usize]) -> Self {
        let r = |o: u64| le32(b, o as usize);
        Config {
            status: r(cfg::STATUS),
            max_dataqueues: r(cfg::MAX_DATAQUEUES),
            services: r(cfg::CRYPTO_SERVICES),
            cipher_algos: r(cfg::CIPHER_ALGO_L) as u64 | (r(cfg::CIPHER_ALGO_H) as u64) << 32,
            hash_algos: r(cfg::HASH_ALGO),
            mac_algos: r(cfg::MAC_ALGO_L) as u64 | (r(cfg::MAC_ALGO_H) as u64) << 32,
            aead_algos: r(cfg::AEAD_ALGO),
            max_cipher_key_len: r(cfg::MAX_CIPHER_KEY_LEN),
            max_auth_key_len: r(cfg::MAX_AUTH_KEY_LEN),
            // The AKCIPHER mask is meaningful only with the service bit
            // (a VirtIO 1.2 device keeps the word reserved).
            akcipher_algos: if r(cfg::CRYPTO_SERVICES) & (1 << Service::Akcipher as u32) != 0 {
                r(cfg::AKCIPHER_ALGO)
            } else {
                0
            },
            max_size: r(cfg::MAX_SIZE) as u64 | (r(cfg::MAX_SIZE + 4) as u64) << 32,
        }
    }

    /// The image [`Config::parse`] reads (the device model serves it).
    pub fn encode(&self) -> [u8; cfg::LEN as usize] {
        let mut b = [0u8; cfg::LEN as usize];
        let mut put =
            |o: u64, v: u32| b[o as usize..o as usize + 4].copy_from_slice(&v.to_le_bytes());
        put(cfg::STATUS, self.status);
        put(cfg::MAX_DATAQUEUES, self.max_dataqueues);
        put(cfg::CRYPTO_SERVICES, self.services);
        put(cfg::CIPHER_ALGO_L, self.cipher_algos as u32);
        put(cfg::CIPHER_ALGO_H, (self.cipher_algos >> 32) as u32);
        put(cfg::HASH_ALGO, self.hash_algos);
        put(cfg::MAC_ALGO_L, self.mac_algos as u32);
        put(cfg::MAC_ALGO_H, (self.mac_algos >> 32) as u32);
        put(cfg::AEAD_ALGO, self.aead_algos);
        put(cfg::MAX_CIPHER_KEY_LEN, self.max_cipher_key_len);
        put(cfg::MAX_AUTH_KEY_LEN, self.max_auth_key_len);
        put(cfg::AKCIPHER_ALGO, self.akcipher_algos);
        put(cfg::MAX_SIZE, self.max_size as u32);
        put(cfg::MAX_SIZE + 4, (self.max_size >> 32) as u32);
        b
    }
}

/// The request encoding the negotiated features select.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct Format {
    /// `VIRTIO_CRYPTO_F_REVISION_1`: exact-size fixed-length fields.
    pub rev1: bool,
    /// Bit per [`Service`]: its stateless mode is negotiated.
    pub stateless: u8,
}

impl Format {
    /// The format for negotiated feature bits `features`.
    pub fn from_features(features: u64) -> Self {
        let rev1 = features & (1 << F_REVISION_1) != 0;
        let mut stateless = 0u8;
        if rev1 {
            for s in Service::ALL {
                if features & (1 << s.stateless_feature()) != 0 {
                    stateless |= 1 << s as u32;
                }
            }
        }
        Format { rev1, stateless }
    }

    pub fn stateless(&self, s: Service) -> bool {
        self.stateless & (1 << s as u32) != 0
    }
}

// ── Sizes ───────────────────────────────────────────────────────────

/// `struct virtio_crypto_ctrl_header`.
pub const CTRL_HDR_LEN: usize = 16;
/// `VIRTIO_CRYPTO_CTRLQ_OP_SPEC_HDR_LEGACY`.
pub const CTRLQ_FLF_LEGACY: usize = 56;
/// `struct virtio_crypto_op_header`.
pub const DATA_HDR_LEN: usize = 24;
/// `VIRTIO_CRYPTO_DATAQ_OP_SPEC_HDR_LEGACY`.
pub const DATAQ_FLF_LEGACY: usize = 48;
/// `struct virtio_crypto_create_session_input`.
pub const SESSION_INPUT_LEN: usize = 16;
/// `VIRTIO_CRYPTO_SYM_SESS_OP_SPEC_HDR_SIZE`.
const SYM_SESS_OP_SPEC_HDR_SIZE: usize = 48;
/// `VIRTIO_CRYPTO_SYM_DATA_REQ_HDR_SIZE`.
const SYM_DATA_REQ_HDR_SIZE: usize = 40;
/// `VIRTIO_CRYPTO_SYM_DATE_REQ_HDR_STATELESS_SIZE`.
const SYM_DATA_REQ_HDR_STATELESS_SIZE: usize = 72;
/// `VIRTIO_CRYPTO_AKCIPHER_SESS_ALGO_SPEC_HDR_SIZE`.
const AKCIPHER_SESS_ALGO_SPEC_HDR_SIZE: usize = 44;

fn le32(b: &[u8], at: usize) -> u32 {
    let mut w = [0u8; 4];
    w.copy_from_slice(&b[at..at + 4]);
    u32::from_le_bytes(w)
}

fn le64(b: &[u8], at: usize) -> u64 {
    let mut w = [0u8; 8];
    w.copy_from_slice(&b[at..at + 8]);
    u64::from_le_bytes(w)
}

/// Little-endian writer. Its buffer is wiped on drop: requests carry
/// keys and plaintext.
struct W(Zeroizing<Vec<u8>>);

impl W {
    fn with_capacity(n: usize) -> Self {
        W(Zeroizing::new(Vec::with_capacity(n)))
    }
    fn u32(&mut self, v: u32) -> &mut Self {
        self.0.extend_from_slice(&v.to_le_bytes());
        self
    }
    fn u64(&mut self, v: u64) -> &mut Self {
        self.0.extend_from_slice(&v.to_le_bytes());
        self
    }
    fn bytes(&mut self, b: &[u8]) -> &mut Self {
        self.0.extend_from_slice(b);
        self
    }
    /// Zero-pad to `len` bytes from `start`.
    fn pad_from(&mut self, start: usize, len: usize) -> &mut Self {
        let end = start + len;
        if self.0.len() < end {
            self.0.resize(end, 0);
        }
        self
    }
    fn len(&self) -> usize {
        self.0.len()
    }
}

// ── Control queue ───────────────────────────────────────────────────

/// Algorithm-specific AKCIPHER session parameters (`algo_flf`).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum AkPara {
    /// `struct virtio_crypto_rsa_session_para`.
    Rsa { padding: u32, hash: u32 },
    /// `struct virtio_crypto_ecdsa_session_para`.
    Ecdsa { curve: u32 },
}

/// What a session (or a stateless request) is for.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum SessionPara {
    /// CIPHER, `op` = [`OP_ENCRYPT`] / [`OP_DECRYPT`]; key in the vlf.
    Cipher { algo: u32, op: u32 },
    /// HASH; no key.
    Hash { algo: u32, result_len: u32 },
    /// MAC; the authentication key in the vlf.
    Mac { algo: u32, result_len: u32 },
    /// AEAD; key in the vlf. `aad_len` is fixed per session.
    Aead {
        algo: u32,
        tag_len: u32,
        aad_len: u32,
        op: u32,
    },
    /// AKCIPHER; DER key in the vlf.
    Akcipher {
        algo: u32,
        key_type: u32,
        para: AkPara,
    },
}

impl SessionPara {
    pub fn service(&self) -> Service {
        match self {
            SessionPara::Cipher { .. } => Service::Cipher,
            SessionPara::Hash { .. } => Service::Hash,
            SessionPara::Mac { .. } => Service::Mac,
            SessionPara::Aead { .. } => Service::Aead,
            SessionPara::Akcipher { .. } => Service::Akcipher,
        }
    }

    pub fn algo(&self) -> u32 {
        match *self {
            SessionPara::Cipher { algo, .. }
            | SessionPara::Hash { algo, .. }
            | SessionPara::Mac { algo, .. }
            | SessionPara::Aead { algo, .. }
            | SessionPara::Akcipher { algo, .. } => algo,
        }
    }
}

fn ctrl_header(w: &mut W, opcode: u32, algo: u32) {
    // `flag` and `reserved` (Linux: `queue_id`) are zero.
    w.u32(opcode).u32(algo).u32(0).u32(0);
}

/// A session-create request: header, fixed-length fields, key. The
/// device answers into [`SESSION_INPUT_LEN`] bytes
/// ([`parse_session_input`]).
pub fn ctrl_create(fmt: Format, para: &SessionPara, key: &[u8]) -> Zeroizing<Vec<u8>> {
    let mut w = W::with_capacity(CTRL_HDR_LEN + CTRLQ_FLF_LEGACY + key.len());
    ctrl_header(&mut w, para.service().create_opcode(), para.algo());
    let flf = w.len();
    let klen = key.len() as u32;
    match *para {
        SessionPara::Cipher { algo, op } => {
            // `virtio_crypto_sym_create_session_flf`: a 48-byte op_flf
            // holding the cipher parameters, then op_type — 56 bytes in
            // both encodings.
            w.u32(algo).u32(klen).u32(op).u32(0);
            w.pad_from(flf, SYM_SESS_OP_SPEC_HDR_SIZE);
            w.u32(SYM_OP_CIPHER).u32(0);
        }
        SessionPara::Hash { algo, result_len } => {
            w.u32(algo).u32(result_len);
        }
        SessionPara::Mac { algo, result_len } => {
            w.u32(algo).u32(result_len).u32(klen).u32(0);
        }
        SessionPara::Aead {
            algo,
            tag_len,
            aad_len,
            op,
        } => {
            w.u32(algo)
                .u32(klen)
                .u32(tag_len)
                .u32(aad_len)
                .u32(op)
                .u32(0);
        }
        SessionPara::Akcipher {
            algo,
            key_type,
            para,
        } => {
            w.u32(algo).u32(key_type).u32(klen);
            let at = w.len();
            match para {
                AkPara::Rsa { padding, hash } => w.u32(padding).u32(hash),
                AkPara::Ecdsa { curve } => w.u32(curve),
            };
            w.pad_from(at, AKCIPHER_SESS_ALGO_SPEC_HDR_SIZE);
        }
    }
    if !fmt.rev1 {
        w.pad_from(flf, CTRLQ_FLF_LEGACY);
    }
    if !matches!(para, SessionPara::Hash { .. }) {
        w.bytes(key);
    }
    w.0
}

/// A session-destroy request; the device answers into one status byte.
pub fn ctrl_destroy(fmt: Format, service: Service, session_id: u64) -> Zeroizing<Vec<u8>> {
    let mut w = W::with_capacity(CTRL_HDR_LEN + CTRLQ_FLF_LEGACY);
    ctrl_header(&mut w, service.destroy_opcode(), 0);
    let flf = w.len();
    w.u64(session_id);
    if !fmt.rev1 {
        w.pad_from(flf, CTRLQ_FLF_LEGACY);
    }
    w.0
}

/// `(session_id, status)` from a create's device-writable area.
pub fn parse_session_input(b: &[u8]) -> Option<(u64, Status)> {
    if b.len() < SESSION_INPUT_LEN {
        return None;
    }
    Some((le64(b, 0), Status::from_u32(le32(b, 8))))
}

// ── Data queues ─────────────────────────────────────────────────────

/// A data operation's variable-length inputs.
#[derive(Copy, Clone, Debug)]
pub enum Op<'a> {
    /// CIPHER: `dst` is as long as `src`.
    Cipher {
        algo: u32,
        encrypt: bool,
        iv: &'a [u8],
        src: &'a [u8],
    },
    /// HASH.
    Hash {
        algo: u32,
        src: &'a [u8],
        result_len: u32,
    },
    /// MAC.
    Mac {
        algo: u32,
        src: &'a [u8],
        result_len: u32,
    },
    /// AEAD. Encrypt: `src` is plaintext, `dst` ciphertext ‖ tag.
    /// Decrypt: `src` is ciphertext ‖ tag, `dst` plaintext (the spec
    /// defines only the encrypt direction's sizes; this is the
    /// symmetric reading).
    Aead {
        algo: u32,
        encrypt: bool,
        iv: &'a [u8],
        aad: &'a [u8],
        src: &'a [u8],
        tag_len: u32,
    },
    /// AKCIPHER encrypt / decrypt / sign: `dst_len` result bytes.
    Akcipher {
        algo: u32,
        opcode: u32,
        src: &'a [u8],
        dst_len: u32,
    },
    /// AKCIPHER verify: signature, then the signed digest; no result
    /// bytes (status only).
    AkVerify {
        algo: u32,
        sig: &'a [u8],
        digest: &'a [u8],
    },
}

impl Op<'_> {
    pub fn service(&self) -> Service {
        match self {
            Op::Cipher { .. } => Service::Cipher,
            Op::Hash { .. } => Service::Hash,
            Op::Mac { .. } => Service::Mac,
            Op::Aead { .. } => Service::Aead,
            Op::Akcipher { .. } | Op::AkVerify { .. } => Service::Akcipher,
        }
    }

    /// Bytes the device writes before the status byte.
    pub fn result_len(&self) -> usize {
        match *self {
            Op::Cipher { src, .. } => src.len(),
            Op::Hash { result_len, .. } | Op::Mac { result_len, .. } => result_len as usize,
            Op::Aead {
                encrypt,
                src,
                tag_len,
                ..
            } => {
                if encrypt {
                    src.len() + tag_len as usize
                } else {
                    src.len().saturating_sub(tag_len as usize)
                }
            }
            Op::Akcipher { dst_len, .. } => dst_len as usize,
            Op::AkVerify { .. } => 0,
        }
    }

    /// The size of the variable-length part, the quantity `max_size`
    /// bounds (§5.9.5).
    pub fn vlf_len(&self, key_len: usize) -> usize {
        let input = match *self {
            Op::Cipher { iv, src, .. } => iv.len() + src.len(),
            Op::Hash { src, .. } | Op::Mac { src, .. } => src.len(),
            Op::Aead { iv, aad, src, .. } => iv.len() + aad.len() + src.len(),
            Op::Akcipher { src, .. } => src.len(),
            Op::AkVerify { sig, digest, .. } => sig.len() + digest.len(),
        };
        key_len + input + self.result_len()
    }
}

/// Session mode or stateless mode.
#[derive(Copy, Clone, Debug)]
pub enum Mode<'a> {
    /// The request names a session the control queue created.
    Session(u64),
    /// The request carries its parameters and key (the service's
    /// `*_STATELESS_MODE` is negotiated).
    Stateless {
        para: &'a SessionPara,
        key: &'a [u8],
    },
}

/// Errors building a request.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum ProtoError {
    /// A length does not fit its 32-bit field, or an AEAD decrypt input
    /// is shorter than its tag.
    Length,
    /// The stateless parameters are for another service.
    Mismatch,
}

/// A data request: the device-readable bytes and the size of the
/// device-writable area (`result_len` bytes, then the status byte).
#[derive(Debug)]
pub struct DataReq {
    pub out: Zeroizing<Vec<u8>>,
    pub result_len: usize,
}

impl DataReq {
    /// Device-writable bytes.
    pub fn in_len(&self) -> usize {
        self.result_len + 1
    }
}

fn len32(n: usize) -> Result<u32, ProtoError> {
    u32::try_from(n).map_err(|_| ProtoError::Length)
}

/// Build a data request for `op`.
pub fn data_req(fmt: Format, mode: Mode<'_>, op: &Op<'_>) -> Result<DataReq, ProtoError> {
    let service = op.service();
    let (session_id, stateless) = match mode {
        Mode::Session(id) => (id, None),
        Mode::Stateless { para, key } => {
            if para.service() != service {
                return Err(ProtoError::Mismatch);
            }
            (0, Some((para, key)))
        }
    };
    if let Op::Aead {
        encrypt: false,
        src,
        tag_len,
        ..
    } = *op
    {
        if src.len() < tag_len as usize {
            return Err(ProtoError::Length);
        }
    }
    let key_len = stateless.map_or(0, |(_, k)| k.len());
    let mut w =
        W::with_capacity(DATA_HDR_LEN + SYM_DATA_REQ_HDR_STATELESS_SIZE + 4 + op.vlf_len(key_len));
    let (opcode, algo) = match *op {
        Op::Cipher { algo, encrypt, .. } => (
            if encrypt {
                OP_CIPHER_ENCRYPT
            } else {
                OP_CIPHER_DECRYPT
            },
            algo,
        ),
        Op::Hash { algo, .. } => (OP_HASH, algo),
        Op::Mac { algo, .. } => (OP_MAC, algo),
        Op::Aead { algo, encrypt, .. } => (
            if encrypt {
                OP_AEAD_ENCRYPT
            } else {
                OP_AEAD_DECRYPT
            },
            algo,
        ),
        Op::Akcipher { algo, opcode, .. } => (opcode, algo),
        Op::AkVerify { algo, .. } => (OP_AKCIPHER_VERIFY, algo),
    };
    // §5.9.7.2.1: with the service's stateless mode negotiated, session
    // requests carry VIRTIO_CRYPTO_FLAG_SESSION_MODE and stateless ones
    // zero; otherwise the flag is zero (as Linux sends it).
    let flag = if fmt.stateless(service) && stateless.is_none() {
        FLAG_SESSION_MODE
    } else {
        0
    };
    w.u32(opcode).u32(algo).u64(session_id).u32(flag).u32(0);
    let flf = w.len();
    let result_len = op.result_len();

    match (*op, stateless) {
        (Op::Cipher { iv, src, .. }, None) => {
            // `virtio_crypto_sym_data_flf`: 40-byte op_type_flf holding
            // `virtio_crypto_cipher_data_flf`, then op_type: 48 bytes in
            // both encodings.
            w.u32(len32(iv.len())?)
                .u32(len32(src.len())?)
                .u32(len32(src.len())?)
                .u32(0);
            w.pad_from(flf, SYM_DATA_REQ_HDR_SIZE);
            w.u32(SYM_OP_CIPHER).u32(0);
            w.bytes(iv).bytes(src);
        }
        (Op::Cipher { iv, src, .. }, Some((para, key))) => {
            let SessionPara::Cipher { algo, op } = *para else {
                return Err(ProtoError::Mismatch);
            };
            // `virtio_crypto_sym_data_flf_stateless`: 72-byte
            // op_type_flf, then op_type.
            w.u32(algo)
                .u32(len32(key.len())?)
                .u32(op)
                .u32(len32(iv.len())?)
                .u32(len32(src.len())?)
                .u32(len32(src.len())?);
            w.pad_from(flf, SYM_DATA_REQ_HDR_STATELESS_SIZE);
            w.u32(SYM_OP_CIPHER);
            w.bytes(key).bytes(iv).bytes(src);
        }
        (
            Op::Hash {
                src, result_len, ..
            },
            None,
        )
        | (
            Op::Mac {
                src, result_len, ..
            },
            None,
        ) => {
            w.u32(len32(src.len())?).u32(result_len);
            pad_legacy(&mut w, fmt, flf);
            w.bytes(src);
        }
        (
            Op::Hash {
                src, result_len, ..
            },
            Some((para, _)),
        ) => {
            let SessionPara::Hash { algo, .. } = *para else {
                return Err(ProtoError::Mismatch);
            };
            w.u32(algo).u32(len32(src.len())?).u32(result_len).u32(0);
            w.bytes(src);
        }
        (
            Op::Mac {
                src, result_len, ..
            },
            Some((para, key)),
        ) => {
            let SessionPara::Mac { algo, .. } = *para else {
                return Err(ProtoError::Mismatch);
            };
            w.u32(algo)
                .u32(len32(key.len())?)
                .u32(len32(src.len())?)
                .u32(result_len);
            w.bytes(key).bytes(src);
        }
        (
            Op::Aead {
                iv,
                aad,
                src,
                tag_len,
                ..
            },
            None,
        ) => {
            w.u32(len32(iv.len())?)
                .u32(len32(aad.len())?)
                .u32(len32(src.len())?)
                .u32(len32(result_len)?)
                .u32(tag_len)
                .u32(0);
            pad_legacy(&mut w, fmt, flf);
            // §5.9.7.7: iv, source, then AAD.
            w.bytes(iv).bytes(src).bytes(aad);
        }
        (
            Op::Aead {
                iv,
                aad,
                src,
                tag_len,
                ..
            },
            Some((para, key)),
        ) => {
            let SessionPara::Aead { algo, op, .. } = *para else {
                return Err(ProtoError::Mismatch);
            };
            w.u32(algo)
                .u32(len32(key.len())?)
                .u32(op)
                .u32(len32(iv.len())?)
                .u32(tag_len)
                .u32(len32(aad.len())?)
                .u32(len32(src.len())?)
                .u32(len32(result_len)?);
            w.bytes(key).bytes(iv).bytes(src).bytes(aad);
        }
        (Op::Akcipher { src, dst_len, .. }, None) => {
            w.u32(len32(src.len())?).u32(dst_len);
            pad_legacy(&mut w, fmt, flf);
            w.bytes(src);
        }
        (Op::AkVerify { sig, digest, .. }, None) => {
            // §5.9.7.8: src_data_len is the signature's length,
            // dst_data_len the digest's; both travel device-readable.
            w.u32(len32(sig.len())?).u32(len32(digest.len())?);
            pad_legacy(&mut w, fmt, flf);
            w.bytes(sig).bytes(digest);
        }
        (Op::Akcipher { src, dst_len, .. }, Some((para, key))) => {
            ak_stateless_para(&mut w, para, key)?;
            w.u32(len32(src.len())?).u32(dst_len);
            w.bytes(key).bytes(src);
        }
        (Op::AkVerify { sig, digest, .. }, Some((para, key))) => {
            ak_stateless_para(&mut w, para, key)?;
            w.u32(len32(sig.len())?).u32(len32(digest.len())?);
            w.bytes(key).bytes(sig).bytes(digest);
        }
    }
    Ok(DataReq {
        out: w.0,
        result_len,
    })
}

fn pad_legacy(w: &mut W, fmt: Format, flf: usize) {
    if !fmt.rev1 {
        w.pad_from(flf, DATAQ_FLF_LEGACY);
    }
}

/// `virtio_crypto_akcipher_data_flf_stateless.sess_para`: algo,
/// key_type, key_len and the 8-byte parameter union.
fn ak_stateless_para(w: &mut W, para: &SessionPara, key: &[u8]) -> Result<(), ProtoError> {
    let SessionPara::Akcipher {
        algo,
        key_type,
        para,
    } = *para
    else {
        return Err(ProtoError::Mismatch);
    };
    w.u32(algo).u32(key_type).u32(len32(key.len())?);
    match para {
        AkPara::Rsa { padding, hash } => w.u32(padding).u32(hash),
        AkPara::Ecdsa { curve } => w.u32(curve).u32(0),
    };
    Ok(())
}

// ── Decoding (the device side; used by the device model) ────────────

/// A little-endian reader over a request.
#[derive(Debug)]
pub struct R<'a> {
    b: &'a [u8],
    at: usize,
}

impl<'a> R<'a> {
    pub fn new(b: &'a [u8]) -> Self {
        R { b, at: 0 }
    }
    pub fn pos(&self) -> usize {
        self.at
    }
    pub fn u32(&mut self) -> Option<u32> {
        let v = self
            .b
            .get(self.at..self.at + 4)
            .map(|_| le32(self.b, self.at))?;
        self.at += 4;
        Some(v)
    }
    pub fn u64(&mut self) -> Option<u64> {
        let v = self
            .b
            .get(self.at..self.at + 8)
            .map(|_| le64(self.b, self.at))?;
        self.at += 8;
        Some(v)
    }
    pub fn bytes(&mut self, n: usize) -> Option<&'a [u8]> {
        let end = self.at.checked_add(n)?;
        let v = self.b.get(self.at..end)?;
        self.at = end;
        Some(v)
    }
    /// Move to `start + len` (the end of a fixed-length block).
    pub fn seek(&mut self, start: usize, len: usize) -> Option<()> {
        let to = start.checked_add(len)?;
        if to > self.b.len() || to < self.at {
            return None;
        }
        self.at = to;
        Some(())
    }
    pub fn rest(&self) -> usize {
        self.b.len() - self.at
    }
}

/// Fixed-length-field size of a data opcode's session-mode request, as
/// the device parses it (`None` for a service whose stateless mode is
/// negotiated: §5.9.7.2 gives it the stateless layout).
pub fn data_flf_len(fmt: Format, opcode: u32) -> Option<usize> {
    let service = Service::from_u32(opcode >> 8)?;
    if fmt.stateless(service) {
        return None;
    }
    Some(match service {
        Service::Cipher => SYM_DATA_REQ_HDR_SIZE + 8,
        _ if !fmt.rev1 => DATAQ_FLF_LEGACY,
        Service::Hash | Service::Mac | Service::Akcipher => 8,
        Service::Aead => 24,
    })
}

/// Fixed-length-field size of a stateless data request (only
/// meaningful with REVISION_1 and the service's stateless mode).
pub fn data_flf_stateless_len(service: Service) -> usize {
    match service {
        Service::Cipher => SYM_DATA_REQ_HDR_STATELESS_SIZE + 4,
        Service::Hash | Service::Mac => 16,
        Service::Aead => 32,
        Service::Akcipher => 28,
    }
}

/// Fixed-length-field size of a control request.
pub fn ctrl_flf_len(fmt: Format, opcode: u32) -> Option<usize> {
    if !fmt.rev1 {
        return Some(CTRLQ_FLF_LEGACY);
    }
    let service = Service::from_u32(opcode >> 8)?;
    if opcode == service.destroy_opcode() {
        return Some(8);
    }
    if opcode != service.create_opcode() {
        return None;
    }
    Some(match service {
        Service::Cipher => SYM_SESS_OP_SPEC_HDR_SIZE + 8,
        Service::Hash => 8,
        Service::Mac => 16,
        Service::Aead => 24,
        Service::Akcipher => 12 + AKCIPHER_SESS_ALGO_SPEC_HDR_SIZE,
    })
}
