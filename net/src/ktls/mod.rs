// SPDX-License-Identifier: GPL-2.0-only
// SPDX-FileCopyrightText: NARF contributors
// Copyright (c) 2016-2017, Mellanox Technologies. All rights reserved.
// Copyright (c) 2016-2017, Dave Watson <davejwatson@fb.com>. All rights reserved.
// Copyright (c) 2016-2017, Lance Chao <lancerchao@fb.com>. All rights reserved.
// Copyright (c) 2016, Fridolin Pokorny <fridolin.pokorny@gmail.com>. All rights reserved.
// Copyright (c) 2016, Nikos Mavrogiannopoulos <nmav@gnutls.org>. All rights reserved.
// Copyright (c) 2018, Covalent IO, Inc. http://covalent.io
// Copyright (c) 2016 Tom Herbert <tom@herbertland.com>
// Linux sources for portions of this file:
// - include/uapi/linux/tls.h ((GPL-2.0 WITH Linux-syscall-note) OR Linux-OpenIB)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.3-rc4/include/uapi/linux/tls.h
//   Original authors: Mellanox Technologies
//   Option, cmsg, version and cipher numbers and the tls12_crypto_info_* layouts.
// - net/tls/tls_main.c (GPL-2.0 OR Linux-OpenIB)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.3-rc4/net/tls/tls_main.c
//   Original authors: Mellanox Technologies, Dave Watson
//   tls_cipher_desc table; do_tls_setsockopt_conf / validate_crypto_info checks and order.
// - net/tls/tls_sw.c (GPL-2.0 OR Linux-OpenIB)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.3-rc4/net/tls/tls_sw.c
//   Original authors: Mellanox Technologies, Dave Watson, Lance Chao, Fridolin Pokorny, Nikos Mavrogiannopoulos, Covalent IO
//   init_prot_info sizes, tls_rx_msg_size header checks, record seal/open shape.
// - net/tls/tls.h (GPL-2.0 OR Linux-OpenIB)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.3-rc4/net/tls/tls.h
//   Original authors: Tom Herbert, Mellanox Technologies, Dave Watson
//   tls_make_aad, tls_xor_iv_with_seq, tls_advance_record_sn, tls_bigint_increment.
// The upstream files above are dual-licensed; this file takes their GPL-2.0
// option. Record framing is also checked against RFC 5246 §6.2.3.3,
// RFC 7905 and RFC 8446 §5.2–5.3.
// Modified for NARF (Rust rewrite). 2026-12-15.
// Linux kernel credits: see LICENSES.md.

//! Kernel TLS (kTLS) record layer: the protocol half of Linux's `net/tls`
//! software path, independent of any socket.
//!
//! A TLS library finishes the handshake in user space, attaches the `tls`
//! upper-layer protocol to an established TCP socket and hands the kernel
//! one `struct tls12_crypto_info_*` per direction (`setsockopt(SOL_TLS,
//! TLS_TX / TLS_RX)`). From then on the kernel frames, encrypts and
//! decrypts records (RFC 5246 §6.2, RFC 8446 §5) while the application
//! reads and writes plaintext. The socket glue lives in the userspace
//! crate (`socket/ktls.rs`); this module owns what has no socket in it:
//!
//! - the uapi constants and the per-cipher layout table
//!   (`tls_cipher_desc`), and the `setsockopt` validation order of
//!   `do_tls_setsockopt_conf` / `validate_crypto_info`;
//! - [`RecordCipher`]: one direction's AEAD state — nonce construction
//!   (TLS 1.2 explicit nonce, TLS 1.3 and ChaCha20-Poly1305
//!   `iv XOR seq`), additional data per version, header framing, the
//!   sequence-number advance (`tls_advance_record_sn`), the TLS 1.3 inner
//!   content type and padding (`tls_padding_length`);
//! - [`parse_header`]: the record-boundary checks of `tls_rx_msg_size`;
//! - [`stats`]: the `/proc/net/tls_stat` MIB;
//! - [`device`]: NIC offload (`tls_device.c`, `tls_device_fallback.c`):
//!   `tlsdev_ops`, the TX record list and its software fallback, RX
//!   decrypted-byte accounting and resynchronisation;
//! - [`async_crypto`]: `tls_sw`'s asynchronous AEAD path, for an
//!   offload engine whose requests complete out of band;
//! - [`info`]: the `INET_ULP_INFO_TLS` attributes (`tls_get_info`).
//!
//! Key material is held in `Zeroizing` buffers and scrubbed when a
//! direction is dropped (detach, rekey, close).

use alloc::vec::Vec;
use narf_crypto::api::{alloc_aead, alloc_aead_driver, AeadTfm, CryptoError, CryptoFuture};
use narf_lib::errno;
use zeroize::Zeroize;
/// Scrubbed-on-drop buffer for key material and plaintext, re-exported so
/// the socket glue holds TLS data the same way without its own dependency.
pub use zeroize::Zeroizing;

pub mod async_crypto;
pub mod device;
pub mod info;
pub mod stats;

/// `SOL_TLS` (include/linux/socket.h).
pub const SOL_TLS: u32 = 282;
/// `TLS_TX`: transmit crypto state.
pub const TLS_TX: u32 = 1;
/// `TLS_RX`: receive crypto state.
pub const TLS_RX: u32 = 2;
/// `TLS_TX_ZEROCOPY_RO`: sendfile may hand file pages to a device.
pub const TLS_TX_ZEROCOPY_RO: u32 = 3;
/// `TLS_RX_EXPECT_NO_PAD`: TLS 1.3 records are expected unpadded.
pub const TLS_RX_EXPECT_NO_PAD: u32 = 4;
/// `TLS_TX_MAX_PAYLOAD_LEN`: plaintext bytes per transmitted record.
pub const TLS_TX_MAX_PAYLOAD_LEN: u32 = 5;
/// `TLS_SET_RECORD_TYPE` (`sendmsg` control message).
pub const TLS_SET_RECORD_TYPE: i32 = 1;
/// `TLS_GET_RECORD_TYPE` (`recvmsg` control message).
pub const TLS_GET_RECORD_TYPE: i32 = 2;

/// `TLS_1_2_VERSION`.
pub const TLS_1_2_VERSION: u16 = 0x0303;
/// `TLS_1_3_VERSION`.
pub const TLS_1_3_VERSION: u16 = 0x0304;

/// `TLS_CIPHER_AES_GCM_128`.
pub const TLS_CIPHER_AES_GCM_128: u16 = 51;
/// `TLS_CIPHER_AES_GCM_256`.
pub const TLS_CIPHER_AES_GCM_256: u16 = 52;
/// `TLS_CIPHER_AES_CCM_128`.
pub const TLS_CIPHER_AES_CCM_128: u16 = 53;
/// `TLS_CIPHER_CHACHA20_POLY1305`.
pub const TLS_CIPHER_CHACHA20_POLY1305: u16 = 54;
/// `TLS_CIPHER_SM4_GCM`.
pub const TLS_CIPHER_SM4_GCM: u16 = 55;
/// `TLS_CIPHER_SM4_CCM`.
pub const TLS_CIPHER_SM4_CCM: u16 = 56;
/// `TLS_CIPHER_ARIA_GCM_128`.
pub const TLS_CIPHER_ARIA_GCM_128: u16 = 57;
/// `TLS_CIPHER_ARIA_GCM_256`.
pub const TLS_CIPHER_ARIA_GCM_256: u16 = 58;

/// `TLS_HEADER_SIZE`.
pub const TLS_HEADER_SIZE: usize = 5;
/// `TLS_MAX_PAYLOAD_SIZE`: 2^14 plaintext bytes per record.
pub const TLS_MAX_PAYLOAD_SIZE: usize = 1 << 14;
/// `TLS_MIN_RECORD_SIZE_LIM`: the smallest `TLS_TX_MAX_PAYLOAD_LEN`
/// (one less on TLS 1.3, whose content-type byte counts, RFC 8449).
pub const TLS_MIN_RECORD_SIZE_LIM: usize = 1 << 6;
/// `TLS_HANDSHAKE_KEYUPDATE` (RFC 8446 §B.3).
pub const TLS_HANDSHAKE_KEYUPDATE: u8 = 24;
/// `TLS_RECORD_TYPE_ALERT`.
pub const TLS_RECORD_TYPE_ALERT: u8 = 21;
/// `TLS_RECORD_TYPE_HANDSHAKE`.
pub const TLS_RECORD_TYPE_HANDSHAKE: u8 = 22;
/// `TLS_RECORD_TYPE_DATA`.
pub const TLS_RECORD_TYPE_DATA: u8 = 23;
/// `sizeof(struct tls_crypto_info)`: `version` + `cipher_type`.
pub const CRYPTO_INFO_HDR: usize = 4;
/// Every cipher's AEAD nonce (`salt || iv`, or ChaCha20's 12-byte IV).
const NONCE_LEN: usize = 12;
/// `TLS_AES_CCM_IV_B0_BYTE`: CCM `L' = L - 1` for a 12-byte nonce.
const CCM_IV_B0: u8 = 2;

/// One row of Linux's `tls_cipher_desc` table.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CipherDesc {
    /// `TLS_CIPHER_*`.
    pub cipher_type: u16,
    /// The `iv` field of the crypto-info struct.
    pub iv: usize,
    /// Key bytes.
    pub key: usize,
    /// Implicit salt bytes (`salt`), 0 for ChaCha20-Poly1305.
    pub salt: usize,
    /// AEAD tag bytes.
    pub tag: usize,
    /// Record sequence bytes.
    pub rec_seq: usize,
    /// Explicit per-record nonce bytes on a TLS 1.2 record.
    pub nonce: usize,
    /// `sizeof(struct tls12_crypto_info_*)`.
    pub info_len: usize,
    /// Crypto API name (`cipher_name`).
    pub alg: &'static str,
    /// CCM takes Linux's 16-byte IV (`iv_offset` 1).
    pub ccm: bool,
}

const fn desc(
    cipher_type: u16,
    iv: usize,
    key: usize,
    salt: usize,
    nonce: usize,
    alg: &'static str,
    ccm: bool,
) -> CipherDesc {
    CipherDesc {
        cipher_type,
        iv,
        key,
        salt,
        tag: 16,
        rec_seq: 8,
        nonce,
        info_len: CRYPTO_INFO_HDR + iv + key + salt + 8,
        alg,
        ccm,
    }
}

static CIPHERS: [CipherDesc; 8] = [
    desc(TLS_CIPHER_AES_GCM_128, 8, 16, 4, 8, "gcm(aes)", false),
    desc(TLS_CIPHER_AES_GCM_256, 8, 32, 4, 8, "gcm(aes)", false),
    desc(TLS_CIPHER_AES_CCM_128, 8, 16, 4, 8, "ccm(aes)", true),
    desc(
        TLS_CIPHER_CHACHA20_POLY1305,
        12,
        32,
        0,
        0,
        "rfc7539(chacha20,poly1305)",
        false,
    ),
    desc(TLS_CIPHER_SM4_GCM, 8, 16, 4, 8, "gcm(sm4)", false),
    desc(TLS_CIPHER_SM4_CCM, 8, 16, 4, 8, "ccm(sm4)", true),
    desc(TLS_CIPHER_ARIA_GCM_128, 8, 16, 4, 8, "gcm(aria)", false),
    desc(TLS_CIPHER_ARIA_GCM_256, 8, 32, 4, 8, "gcm(aria)", false),
];

/// `get_cipher_desc`: the layout of `cipher_type`, `None` outside
/// `TLS_CIPHER_MIN..=TLS_CIPHER_MAX`.
pub fn cipher_desc(cipher_type: u16) -> Option<&'static CipherDesc> {
    CIPHERS.iter().find(|d| d.cipher_type == cipher_type)
}

impl CipherDesc {
    /// `tls_cipher_desc.offloadable`: the ciphers a NIC may take over
    /// (`tls_set_device_offload`, `tls_sw_fallback_init`): AES-GCM-128 and
    /// AES-GCM-256.
    pub fn offloadable(&self) -> bool {
        matches!(
            self.cipher_type,
            TLS_CIPHER_AES_GCM_128 | TLS_CIPHER_AES_GCM_256
        )
    }

    /// Byte offset of the key in the crypto-info struct.
    pub fn key_offset(&self) -> usize {
        CRYPTO_INFO_HDR + self.iv
    }

    /// Byte offset of the implicit salt in the crypto-info struct.
    pub fn salt_offset(&self) -> usize {
        self.key_offset() + self.key
    }

    /// Byte offset of the record sequence number in the crypto-info struct.
    pub fn rec_seq_offset(&self) -> usize {
        self.salt_offset() + self.salt
    }
}

/// The `version` / `cipher_type` header of a crypto-info buffer.
pub fn info_header(optval: &[u8]) -> Option<(u16, u16)> {
    let h = optval.get(..CRYPTO_INFO_HDR)?;
    Some((
        u16::from_ne_bytes([h[0], h[1]]),
        u16::from_ne_bytes([h[2], h[3]]),
    ))
}

/// Why a `TLS_TX` / `TLS_RX` `setsockopt` failed: the errno, and whether
/// Linux counts it as `TlsTxRekeyError` / `TlsRxRekeyError`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ConfError {
    /// Positive errno.
    pub errno: i32,
    /// The failure happened on a rekey (the direction was configured).
    pub rekey: bool,
}

/// The checks `do_tls_setsockopt_conf` runs before it touches crypto,
/// in Linux's order. `this` is the direction's current
/// `(version, cipher)` if configured, `alt` the other direction's.
/// Returns the cipher layout and whether this is a rekey.
pub fn validate_conf(
    optval: &[u8],
    this: Option<(u16, u16)>,
    alt: Option<(u16, u16)>,
) -> Result<(&'static CipherDesc, bool), ConfError> {
    let einval = |rekey| ConfError {
        errno: errno::EINVAL as i32,
        rekey,
    };
    let Some((version, cipher)) = info_header(optval) else {
        return Err(einval(false));
    };
    let update = match this {
        // "Currently we only support setting crypto info more than one
        // time for TLS 1.3".
        Some((v, _)) if v != TLS_1_3_VERSION => {
            return Err(ConfError {
                errno: errno::EBUSY as i32,
                rekey: true,
            });
        }
        Some((v, c)) => {
            if (version, cipher) != (v, c) {
                return Err(einval(true));
            }
            true
        }
        None => {
            // `validate_crypto_info`.
            if version != TLS_1_2_VERSION && version != TLS_1_3_VERSION {
                return Err(einval(false));
            }
            if matches!(cipher, TLS_CIPHER_ARIA_GCM_128 | TLS_CIPHER_ARIA_GCM_256)
                && version != TLS_1_2_VERSION
            {
                return Err(einval(false));
            }
            if alt.is_some_and(|a| a != (version, cipher)) {
                return Err(einval(false));
            }
            false
        }
    };
    let d = cipher_desc(cipher).ok_or(einval(update))?;
    if optval.len() != d.info_len {
        return Err(einval(update));
    }
    Ok((d, update))
}

/// Per-version framing sizes (`init_prot_info`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Prot {
    /// `TLS_1_2_VERSION` / `TLS_1_3_VERSION`.
    pub version: u16,
    /// The cipher layout.
    pub desc: &'static CipherDesc,
}

impl Prot {
    /// TLS 1.3 framing.
    pub fn tls13(&self) -> bool {
        self.version == TLS_1_3_VERSION
    }

    /// An explicit nonce travels in each record (TLS 1.2, not ChaCha20).
    pub fn explicit_nonce(&self) -> usize {
        if self.tls13() {
            0
        } else {
            self.desc.nonce
        }
    }

    /// `prepend_size`: header plus explicit nonce.
    pub fn prepend_size(&self) -> usize {
        TLS_HEADER_SIZE + self.explicit_nonce()
    }

    /// `tail_size`: TLS 1.3's inner content-type byte.
    pub fn tail_size(&self) -> usize {
        usize::from(self.tls13())
    }

    /// `overhead_size`: wire bytes a record adds to its plaintext.
    pub fn overhead(&self) -> usize {
        self.prepend_size() + self.desc.tag + self.tail_size()
    }

    /// The largest record body `tls_rx_msg_size` accepts.
    pub fn max_body(&self) -> usize {
        TLS_MAX_PAYLOAD_SIZE + self.desc.tag + self.explicit_nonce() + self.tail_size()
    }
}

/// `tls_rx_msg_size`: the full length of the record at the start of
/// `buf`, `Ok(None)` until `prepend_size` bytes are buffered, or the
/// positive errno that stops the parser: a body longer than a maximal
/// record (`EMSGSIZE`), shorter than its tag and explicit nonce
/// (`EBADMSG`), or a version other than `03 03` (`EINVAL`; TLS 1.3 records
/// carry the 1.2 version too).
pub fn parse_header(prot: &Prot, buf: &[u8]) -> Result<Option<usize>, i32> {
    if buf.len() < prot.prepend_size() {
        return Ok(None);
    }
    let data_len = usize::from(u16::from_be_bytes([buf[3], buf[4]]));
    let cipher_overhead = prot.desc.tag + prot.explicit_nonce();
    if data_len > TLS_MAX_PAYLOAD_SIZE + cipher_overhead + prot.tail_size() {
        return Err(errno::EMSGSIZE as i32);
    }
    if data_len < cipher_overhead {
        return Err(errno::EBADMSG as i32);
    }
    if buf[1] != 3 || buf[2] != 3 {
        return Err(errno::EINVAL as i32);
    }
    Ok(Some(TLS_HEADER_SIZE + data_len))
}

/// A record [`RecordCipher::seal`] produced.
#[derive(Debug)]
pub struct Sealed {
    /// Header, explicit nonce, ciphertext and tag.
    pub wire: Vec<u8>,
    /// The record used the last sequence number: `tls_advance_record_sn`
    /// wrapped and aborts the connection with `EBADMSG`.
    pub seq_wrapped: bool,
}

/// A record [`RecordCipher::open`] decrypted.
#[derive(Debug)]
pub struct Opened {
    /// Content type: the header's on TLS 1.2, the inner one on TLS 1.3.
    pub content_type: u8,
    /// The plaintext, TLS 1.3 type byte and padding removed.
    pub data: Vec<u8>,
    /// TLS 1.3 zero padding preceded the content type.
    pub padded: bool,
}

/// One direction's record protection (`struct cipher_context` plus its
/// AEAD transform).
pub struct RecordCipher {
    prot: Prot,
    /// The crypto-info struct as the user supplied it (key included):
    /// `getsockopt` returns it with the live IV and sequence number.
    info: Zeroizing<Vec<u8>>,
    aead: AeadTfm,
    /// `salt || iv` (ChaCha20: the 12-byte IV).
    iv: Zeroizing<[u8; NONCE_LEN]>,
    /// Next record's sequence number, big-endian.
    rec_seq: [u8; 8],
}

impl core::fmt::Debug for RecordCipher {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("RecordCipher")
            .field("prot", &self.prot)
            .finish_non_exhaustive()
    }
}

/// `crypto_alloc_aead` failures as `tls_set_sw_offload` returns them.
pub(crate) fn crypto_errno(e: CryptoError) -> i32 {
    match e {
        CryptoError::NotFound => errno::ENOENT as i32,
        CryptoError::NoKey | CryptoError::BadKey | CryptoError::BadIv => errno::EINVAL as i32,
        CryptoError::Auth => errno::EBADMSG as i32,
        _ => errno::EINVAL as i32,
    }
}

impl RecordCipher {
    /// `tls_set_sw_offload` for one direction: allocate and key the AEAD
    /// from a crypto-info buffer [`validate_conf`] accepted. Like Linux
    /// (`crypto_alloc_aead(name, 0, 0)`) this takes the best implementation,
    /// which may be an offload engine: [`RecordCipher::async_capable`] then
    /// says so, and the socket glue must run requests through
    /// [`async_crypto`] rather than the polling [`RecordCipher::seal`] /
    /// [`RecordCipher::open`].
    pub fn new(desc: &'static CipherDesc, optval: &[u8]) -> Result<Self, i32> {
        Self::with_aead(desc, optval, alloc_aead(desc.alg).map_err(crypto_errno)?)
    }

    /// [`RecordCipher::new`] on the implementation registered as `driver`
    /// (which must serve the cipher's algorithm name).
    pub fn new_with_driver(
        desc: &'static CipherDesc,
        optval: &[u8],
        driver: &str,
    ) -> Result<Self, i32> {
        let aead = alloc_aead_driver(driver).map_err(crypto_errno)?;
        if aead.info().name != desc.alg {
            return Err(errno::ENOENT as i32);
        }
        Self::with_aead(desc, optval, aead)
    }

    fn with_aead(desc: &'static CipherDesc, optval: &[u8], mut aead: AeadTfm) -> Result<Self, i32> {
        let (version, _) = info_header(optval).ok_or(errno::EINVAL as i32)?;
        if optval.len() != desc.info_len {
            return Err(errno::EINVAL as i32);
        }
        let info = Zeroizing::new(optval.to_vec());
        let iv_at = CRYPTO_INFO_HDR;
        let key_at = desc.key_offset();
        let salt_at = desc.salt_offset();
        let seq_at = desc.rec_seq_offset();
        if desc.ccm && aead.info().iv_size != 16 {
            return Err(errno::ENOENT as i32);
        }
        aead.setkey(&info[key_at..salt_at]).map_err(crypto_errno)?;
        aead.set_tag_len(desc.tag).map_err(crypto_errno)?;
        let mut iv = Zeroizing::new([0u8; NONCE_LEN]);
        iv[..desc.salt].copy_from_slice(&info[salt_at..seq_at]);
        iv[desc.salt..desc.salt + desc.iv].copy_from_slice(&info[iv_at..key_at]);
        let mut rec_seq = [0u8; 8];
        rec_seq.copy_from_slice(&info[seq_at..seq_at + 8]);
        Ok(Self {
            prot: Prot { version, desc },
            info,
            aead,
            iv,
            rec_seq,
        })
    }

    /// The AEAD runs on an offload engine (`CRYPTO_ALG_ASYNC`): its
    /// requests may complete later, out of band (`async_capable`).
    pub fn async_capable(&self) -> bool {
        self.aead.info().offload
    }

    /// The implementation's driver name (`cra_driver_name`).
    pub fn driver(&self) -> &str {
        &self.aead.info().driver
    }

    /// The framing this direction uses.
    pub fn prot(&self) -> Prot {
        self.prot
    }

    /// `(version, cipher_type)`.
    pub fn id(&self) -> (u16, u16) {
        (self.prot.version, self.prot.desc.cipher_type)
    }

    /// `do_tls_getsockopt_conf`: the crypto-info struct with the current
    /// IV (`cctx->iv + salt`) and record sequence.
    pub fn crypto_info(&self) -> Zeroizing<Vec<u8>> {
        let d = self.prot.desc;
        let mut out = Zeroizing::new(self.info.to_vec());
        out[CRYPTO_INFO_HDR..CRYPTO_INFO_HDR + d.iv]
            .copy_from_slice(&self.iv[d.salt..d.salt + d.iv]);
        let seq_at = d.info_len - 8;
        out[seq_at..].copy_from_slice(&self.rec_seq);
        out
    }

    /// The sequence number of the next record.
    pub fn rec_seq(&self) -> [u8; 8] {
        self.rec_seq
    }

    /// The 12-byte AEAD nonce of the next record (`tls_fill_prepend` /
    /// `tls_xor_iv_with_seq`).
    fn nonce(&self, explicit: Option<&[u8]>) -> Zeroizing<[u8; NONCE_LEN]> {
        let mut n = self.iv.clone();
        match explicit {
            Some(e) => n[self.prot.desc.salt..].copy_from_slice(e),
            None if self.prot.explicit_nonce() == 0 => {
                for (b, s) in n[4..].iter_mut().zip(self.rec_seq) {
                    *b ^= s;
                }
            }
            None => {}
        }
        n
    }

    /// The IV the AEAD takes: the nonce, or Linux's 16-byte CCM block.
    fn aead_iv(&self, nonce: &[u8; NONCE_LEN]) -> Zeroizing<Vec<u8>> {
        let mut v = Zeroizing::new(Vec::with_capacity(16));
        if self.prot.desc.ccm {
            v.push(CCM_IV_B0);
            v.extend_from_slice(nonce);
            v.extend_from_slice(&[0; 3]);
        } else {
            v.extend_from_slice(nonce);
        }
        v
    }

    /// `tls_make_aad`. `size` is the plaintext length the AAD covers
    /// (TLS 1.3: plaintext plus its type byte).
    fn aad(&self, content_type: u8, size: usize) -> Vec<u8> {
        if self.prot.tls13() {
            let len = (size + self.prot.desc.tag) as u16;
            let l = len.to_be_bytes();
            alloc::vec![TLS_RECORD_TYPE_DATA, 3, 3, l[0], l[1]]
        } else {
            let mut a = Vec::with_capacity(13);
            a.extend_from_slice(&self.rec_seq);
            a.extend_from_slice(&[content_type, 3, 3]);
            a.extend_from_slice(&(size as u16).to_be_bytes());
            a
        }
    }

    /// `tls_advance_record_sn`: bump the sequence (reporting a wrap) and,
    /// on TLS 1.2 with an explicit nonce, the nonce counter.
    fn advance(&mut self) -> bool {
        let wrapped = bigint_increment(&mut self.rec_seq);
        if self.prot.explicit_nonce() != 0 {
            let salt = self.prot.desc.salt;
            bigint_increment(&mut self.iv[salt..]);
        }
        wrapped
    }

    /// Frame and encrypt one record of `content_type` carrying `data`
    /// (at most [`TLS_MAX_PAYLOAD_SIZE`] bytes).
    pub fn seal(&mut self, content_type: u8, data: &[u8]) -> Result<Sealed, i32> {
        let prot = self.prot;
        let mut pt = Zeroizing::new(Vec::with_capacity(data.len() + 1));
        pt.extend_from_slice(data);
        if prot.tls13() {
            pt.push(content_type);
        }
        let nonce = self.nonce(None);
        let aad = self.aad(content_type, pt.len());
        let sealed = self
            .aead
            .seal_sync(&self.aead_iv(&nonce), &aad, &pt)
            .map_err(crypto_errno)?;
        let body = prot.explicit_nonce() + sealed.len();
        let mut wire = Vec::with_capacity(TLS_HEADER_SIZE + body);
        wire.push(if prot.tls13() {
            TLS_RECORD_TYPE_DATA
        } else {
            content_type
        });
        wire.extend_from_slice(&[3, 3]);
        wire.extend_from_slice(&(body as u16).to_be_bytes());
        wire.extend_from_slice(&nonce[prot.desc.salt..prot.desc.salt + prot.explicit_nonce()]);
        wire.extend_from_slice(&sealed);
        let seq_wrapped = self.advance();
        Ok(Sealed { wire, seq_wrapped })
    }

    /// Decrypt one whole record (header included) that [`parse_header`]
    /// delimited. Fails with `EBADMSG` on an authentication failure or a
    /// TLS 1.3 record with no non-zero content type.
    pub fn open(&mut self, record: &[u8]) -> Result<Opened, i32> {
        let prot = self.prot;
        let ebadmsg = errno::EBADMSG as i32;
        let pre = prot.prepend_size();
        if record.len() < pre + prot.desc.tag {
            return Err(ebadmsg);
        }
        let explicit = (prot.explicit_nonce() != 0).then(|| &record[TLS_HEADER_SIZE..pre]);
        let nonce = self.nonce(explicit);
        let ct = &record[pre..];
        let aad = self.aad(record[0], ct.len() - prot.desc.tag);
        let mut pt = Zeroizing::new(
            self.aead
                .open_sync(&self.aead_iv(&nonce), &aad, ct)
                .map_err(|_| ebadmsg)?,
        );
        let (content_type, padded) = if prot.tls13() {
            // `tls_padding_length`: the last non-zero byte is the type.
            let Some(at) = pt.iter().rposition(|&b| b != 0) else {
                return Err(ebadmsg);
            };
            let ty = pt[at];
            let padded = at + 1 != pt.len();
            pt.truncate(at);
            (ty, padded)
        } else {
            (record[0], false)
        };
        // A receive-side wrap is not reachable before 2^64 records.
        let _ = self.advance();
        Ok(Opened {
            content_type,
            data: core::mem::take(&mut *pt),
            padded,
        })
    }
}

impl RecordCipher {
    /// The pieces of the next record [`RecordCipher::seal`] would build,
    /// with the sequence advanced: header plus explicit nonce, the AEAD IV
    /// and additional data, and the plaintext (TLS 1.3: with its type
    /// byte).
    fn next_record(&mut self, content_type: u8, data: &[u8]) -> SealParts {
        let prot = self.prot;
        let mut pt = Zeroizing::new(Vec::with_capacity(data.len() + 1));
        pt.extend_from_slice(data);
        if prot.tls13() {
            pt.push(content_type);
        }
        let nonce = self.nonce(None);
        let aad = self.aad(content_type, pt.len());
        let body = prot.explicit_nonce() + pt.len() + prot.desc.tag;
        let mut prefix = Vec::with_capacity(prot.prepend_size());
        prefix.push(if prot.tls13() {
            TLS_RECORD_TYPE_DATA
        } else {
            content_type
        });
        prefix.extend_from_slice(&[3, 3]);
        prefix.extend_from_slice(&(body as u16).to_be_bytes());
        prefix.extend_from_slice(&nonce[prot.desc.salt..prot.desc.salt + prot.explicit_nonce()]);
        let iv = self.aead_iv(&nonce);
        let seq_wrapped = self.advance();
        SealParts {
            prefix,
            iv,
            aad,
            pt,
            seq_wrapped,
        }
    }

    /// The record a NIC encrypts (`tls_device_record_close` +
    /// `tls_push_record`): header and explicit nonce filled in
    /// (`tls_fill_prepend`), the plaintext, and a zeroed placeholder for
    /// the tag the device writes; the sequence advances as after a
    /// [`RecordCipher::seal`]. TLS 1.2 only (the only version a device
    /// offloads). Returns the record and whether the sequence wrapped.
    pub fn frame_plain(
        &mut self,
        content_type: u8,
        data: &[u8],
    ) -> Result<(Zeroizing<Vec<u8>>, bool), i32> {
        if self.prot.tls13() {
            return Err(errno::EOPNOTSUPP as i32);
        }
        let tag = self.prot.desc.tag;
        let parts = self.next_record(content_type, data);
        let mut rec = Zeroizing::new(Vec::with_capacity(parts.prefix.len() + data.len() + tag));
        rec.extend_from_slice(&parts.prefix);
        rec.extend_from_slice(&parts.pt);
        let framed = rec.len() + tag;
        rec.resize(framed, 0);
        Ok((rec, parts.seq_wrapped))
    }

    /// Account for a record the NIC already decrypted in place
    /// (`tls_decrypt_device` returning 1): no AEAD runs, the content type
    /// is the header's (TLS 1.2), and the sequence advances
    /// (`tls_advance_record_sn`).
    pub fn open_decrypted(&mut self, record: &[u8]) -> Result<Opened, i32> {
        let prot = self.prot;
        let pre = prot.prepend_size();
        if prot.tls13() || record.len() < pre + prot.desc.tag {
            return Err(errno::EBADMSG as i32);
        }
        let data = record[pre..record.len() - prot.desc.tag].to_vec();
        let _ = self.advance();
        Ok(Opened {
            content_type: record[0],
            data,
            padded: false,
        })
    }

    /// The GCM keystream that covers the data of `record` (a whole TLS
    /// 1.2 record, header first) under this direction's next sequence
    /// number: the bytes `tls_device_reencrypt` XORs back into the parts
    /// a NIC decrypted, so the record is ciphertext again. Does not
    /// advance the sequence.
    pub fn keystream(&self, record: &[u8]) -> Result<Zeroizing<Vec<u8>>, i32> {
        let prot = self.prot;
        let pre = prot.prepend_size();
        if prot.tls13() || !prot.desc.offloadable() || record.len() < pre + prot.desc.tag {
            return Err(errno::EINVAL as i32);
        }
        let n = record.len() - pre - prot.desc.tag;
        let nonce = self.nonce(Some(&record[TLS_HEADER_SIZE..pre]));
        let zeros = Zeroizing::new(alloc::vec![0u8; n]);
        let mut ks = Zeroizing::new(
            self.aead
                .seal_sync(&self.aead_iv(&nonce), &[], &zeros)
                .map_err(crypto_errno)?,
        );
        ks.truncate(n);
        Ok(ks)
    }

    /// Submit the encryption of one record to the AEAD without waiting
    /// (`tls_do_encryption` with `tls_encrypt_done` as the callback): the
    /// sequence advances now, the ciphertext arrives when the returned
    /// request completes.
    pub fn seal_async(&mut self, content_type: u8, data: &[u8]) -> PendingSeal {
        let parts = self.next_record(content_type, data);
        let fut = self.aead.seal(&parts.iv, parts.aad, parts.pt.to_vec());
        PendingSeal {
            prefix: parts.prefix,
            fut: Some(fut),
            done: None,
            seq_wrapped: parts.seq_wrapped,
        }
    }

    /// Submit the decryption of one whole record without waiting
    /// (`tls_do_decryption` with `darg->async`): the sequence advances now
    /// (`tls_rx_one_record`), the plaintext arrives when the returned
    /// request completes.
    pub fn open_async(&mut self, record: &[u8]) -> Result<PendingOpen, i32> {
        let prot = self.prot;
        let pre = prot.prepend_size();
        if record.len() < pre + prot.desc.tag {
            return Err(errno::EBADMSG as i32);
        }
        let explicit = (prot.explicit_nonce() != 0).then(|| &record[TLS_HEADER_SIZE..pre]);
        let nonce = self.nonce(explicit);
        let ct = &record[pre..];
        let aad = self.aad(record[0], ct.len() - prot.desc.tag);
        let fut = self.aead.open(&self.aead_iv(&nonce), aad, ct.to_vec());
        let _ = self.advance();
        Ok(PendingOpen {
            fut: Some(fut),
            done: None,
            header_type: record[0],
            tls13: prot.tls13(),
            len: record.len(),
        })
    }
}

struct SealParts {
    prefix: Vec<u8>,
    iv: Zeroizing<Vec<u8>>,
    aad: Vec<u8>,
    pt: Zeroizing<Vec<u8>>,
    seq_wrapped: bool,
}

/// A record whose encryption an AEAD is running (Linux's `tls_rec` on
/// `tx_list` while `encrypt_pending`).
pub struct PendingSeal {
    prefix: Vec<u8>,
    fut: Option<CryptoFuture>,
    done: Option<Result<Vec<u8>, CryptoError>>,
    /// The record used the last sequence number.
    pub seq_wrapped: bool,
}

impl core::fmt::Debug for PendingSeal {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("PendingSeal")
            .field("in_flight", &self.fut.is_some())
            .finish_non_exhaustive()
    }
}

impl PendingSeal {
    /// Poll the request once; `true` once it has completed.
    pub fn poll(&mut self, cx: &mut core::task::Context<'_>) -> bool {
        if let Some(fut) = self.fut.as_mut() {
            if let core::task::Poll::Ready(r) = fut.as_mut().poll(cx) {
                self.fut = None;
                self.done = Some(r);
            }
        }
        self.done.is_some()
    }

    /// The completed record's wire bytes, or the positive errno the
    /// request failed with. `None` while it is in flight.
    pub fn take(&mut self) -> Option<Result<Vec<u8>, i32>> {
        let r = self.done.take()?;
        Some(r.map_err(crypto_errno).map(|sealed| {
            let mut wire = core::mem::take(&mut self.prefix);
            wire.extend_from_slice(&sealed);
            wire
        }))
    }
}

/// A record whose decryption an AEAD is running (`decrypt_pending`).
pub struct PendingOpen {
    fut: Option<CryptoFuture>,
    done: Option<Result<Vec<u8>, CryptoError>>,
    header_type: u8,
    tls13: bool,
    len: usize,
}

impl core::fmt::Debug for PendingOpen {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("PendingOpen")
            .field("in_flight", &self.fut.is_some())
            .field("len", &self.len)
            .finish_non_exhaustive()
    }
}

impl PendingOpen {
    /// Poll the request once; `true` once it has completed.
    pub fn poll(&mut self, cx: &mut core::task::Context<'_>) -> bool {
        if let Some(fut) = self.fut.as_mut() {
            if let core::task::Poll::Ready(r) = fut.as_mut().poll(cx) {
                self.fut = None;
                self.done = Some(r);
            }
        }
        self.done.is_some()
    }

    /// Wire length of the record.
    pub fn record_len(&self) -> usize {
        self.len
    }

    /// The decrypted record, or `EBADMSG` (authentication failure or a TLS
    /// 1.3 record with no content type) / the engine's errno. `None` while
    /// in flight.
    pub fn take(&mut self) -> Option<Result<Opened, i32>> {
        let r = self.done.take()?;
        Some(match r {
            Err(CryptoError::Auth) => Err(errno::EBADMSG as i32),
            Err(e) => Err(crypto_errno(e)),
            Ok(pt) => {
                let mut pt = Zeroizing::new(pt);
                if self.tls13 {
                    match pt.iter().rposition(|&b| b != 0) {
                        None => Err(errno::EBADMSG as i32),
                        Some(at) => {
                            let ty = pt[at];
                            let padded = at + 1 != pt.len();
                            pt.truncate(at);
                            Ok(Opened {
                                content_type: ty,
                                data: core::mem::take(&mut *pt),
                                padded,
                            })
                        }
                    }
                } else {
                    Ok(Opened {
                        content_type: self.header_type,
                        data: core::mem::take(&mut *pt),
                        padded: false,
                    })
                }
            }
        })
    }
}

impl Drop for RecordCipher {
    fn drop(&mut self) {
        self.rec_seq.zeroize();
    }
}

/// `tls_bigint_increment`: big-endian increment; `true` on wrap to zero.
fn bigint_increment(buf: &mut [u8]) -> bool {
    for b in buf.iter_mut().rev() {
        *b = b.wrapping_add(1);
        if *b != 0 {
            return false;
        }
    }
    true
}

#[cfg(any(test, feature = "kernel-test"))]
mod async_tests;
#[cfg(any(test, feature = "kernel-test"))]
pub mod device_model;
#[cfg(any(test, feature = "kernel-test"))]
mod device_tests;
#[cfg(any(test, feature = "kernel-test"))]
pub(crate) mod tests;
