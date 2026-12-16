// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Related Linux source (v7.3-rc4): none (Linux has no authenticated
// IPC ring; record protection follows RFC 8446 §5.2–§5.3).
// Linux kernel credits: see LICENSES.md.

//! SecureRing record layer: the ring slot type, per-direction traffic
//! keys, the nonce, and sealing / opening one record.
//!
//! A record is protected with the negotiated AEAD from the crypto API
//! (`gcm(aes)` with a 256-bit key, or `rfc7539(chacha20,poly1305)`).
//! Its header travels in clear in the slot and is the AEAD's
//! associated data:
//!
//! ```text
//! AAD   = "NSR1" ‖ ctype(1) ‖ dir(1) ‖ BE32(epoch) ‖ BE64(seq) ‖ BE32(len)
//! nonce = iv ⊕ (BE32(dir << 31 | epoch) ‖ BE64(seq))
//! ```
//!
//! `dir` is 0 for initiator → responder and 1 for responder →
//! initiator; `epoch` is the direction's key generation (31 bits);
//! `seq` counts records within the epoch from 0; `len` is the
//! plaintext length. `iv` is the direction's 12-byte static IV from the
//! key schedule. The direction bit keeps the two directions' nonces
//! disjoint even when they share a key (they do not: each direction
//! has its own secret), and the sender ratchets to the next epoch
//! before `seq` reaches its rekey limit, so no (key, nonce) pair is
//! ever used twice.
//!
//! Payloads up to [`INLINE_MAX`] bytes are sealed into the slot itself
//! ([`Frame::Inline`]); larger ones put the ciphertext in a separate
//! buffer whose ownership moves through the ring, with the tag in the
//! slot ([`Frame::Bulk`]).

use alloc::vec::Vec;

use narf_ipc::Retag;
use zeroize::{Zeroize, Zeroizing};

use super::replay::{Replay, ReplayWindow};
use super::schedule::{self, Secret};
use super::{Aead, Error};
use crate::api::{self, AeadTfm, CryptoError as ApiError};

/// AEAD tag length.
pub const TAG_LEN: usize = 16;
/// Largest payload sealed inline in the ring slot.
pub const INLINE_MAX: usize = 192;
/// Largest payload of one record (16 MiB).
pub const MAX_MESSAGE: usize = 1 << 24;
/// Highest key epoch: 31 bits, the nonce's top bit is the direction.
pub const MAX_EPOCH: u32 = (1 << 31) - 1;
/// AAD length.
pub const AAD_LEN: usize = 22;

/// Record content type (`ctype`).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum ContentType {
    /// Handshake messages under the handshake traffic keys.
    Handshake = 1,
    /// Application data.
    Data = 2,
    /// Authenticated close (empty payload).
    Close = 3,
}

/// Direction bit: initiator → responder.
pub const DIR_I2R: u8 = 0;
/// Direction bit: responder → initiator.
pub const DIR_R2I: u8 = 1;

/// Record header: in clear in the slot, authenticated as the AAD.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct RecordHeader {
    /// [`ContentType`] as a byte.
    pub ctype: u8,
    /// [`DIR_I2R`] or [`DIR_R2I`].
    pub dir: u8,
    /// Key epoch of the sending direction.
    pub epoch: u32,
    /// Record number within the epoch.
    pub seq: u64,
    /// Plaintext length.
    pub len: u32,
}

impl RecordHeader {
    /// The associated data this header contributes.
    pub fn aad(&self) -> [u8; AAD_LEN] {
        let mut a = [0u8; AAD_LEN];
        a[..4].copy_from_slice(b"NSR1");
        a[4] = self.ctype;
        a[5] = self.dir;
        a[6..10].copy_from_slice(&self.epoch.to_be_bytes());
        a[10..18].copy_from_slice(&self.seq.to_be_bytes());
        a[18..22].copy_from_slice(&self.len.to_be_bytes());
        a
    }
}

/// A record sealed into the slot: `body[..len + TAG_LEN]` is
/// ciphertext ‖ tag.
#[derive(Clone, Debug)]
pub struct InlineRecord {
    /// Header (the AAD).
    pub hdr: RecordHeader,
    /// Ciphertext ‖ tag, zero-padded.
    pub body: [u8; INLINE_MAX + TAG_LEN],
}

/// A record whose ciphertext lives in a separate buffer: the slot
/// carries the header, the tag and the buffer's ownership.
#[derive(Clone, Debug)]
pub struct BulkRecord {
    /// Header (the AAD).
    pub hdr: RecordHeader,
    /// AEAD tag.
    pub tag: [u8; TAG_LEN],
    /// Ciphertext (`hdr.len` bytes).
    pub body: Vec<u8>,
}

/// One Narf-Ring slot of a SecureRing.
#[derive(Clone, Debug)]
pub enum Frame {
    /// A plaintext handshake message (Hello, Reply).
    Hello(Vec<u8>),
    /// A protected record sealed inline.
    Inline(InlineRecord),
    /// A protected record with its ciphertext out of line.
    Bulk(BulkRecord),
}

// In-kernel rings keep producer and consumer in one address space and
// one MTE domain, so a `Bulk` buffer pointer needs no retag: the
// identity default is correct. A cross-domain ring replaces the `Vec`
// with a shared-region capability (spec §3.6) and retags there.
impl Retag for Frame {}

/// One direction's current traffic keys.
pub(super) struct TrafficKeys {
    suite: Aead,
    secret: Secret,
    iv: Zeroizing<[u8; 12]>,
    tfm: AeadTfm,
    epoch: u32,
}

impl TrafficKeys {
    /// Keys of `secret` at `epoch`: `key = Expand-Label(secret, "key")`,
    /// `iv = Expand-Label(secret, "iv")`.
    pub(super) fn new(suite: Aead, secret: &[u8; 32], epoch: u32) -> Result<Self, Error> {
        let mut key_buf = Zeroizing::new([0u8; 32]);
        let key = &mut key_buf[..suite.key_len()];
        schedule::expand_label(secret, b"key", b"", key);
        let mut iv = Zeroizing::new([0u8; 12]);
        schedule::expand_label(secret, b"iv", b"", &mut iv[..]);
        let mut tfm = api::alloc_aead(suite.api_name()).map_err(Error::Crypto)?;
        tfm.setkey(key).map_err(Error::Crypto)?;
        tfm.set_tag_len(TAG_LEN).map_err(Error::Crypto)?;
        Ok(Self {
            suite,
            secret: Zeroizing::new(*secret),
            iv,
            tfm,
            epoch,
        })
    }

    /// The next epoch's keys: `secret' = Expand-Label(secret, "upd")`.
    fn next(&self) -> Result<Self, Error> {
        if self.epoch >= MAX_EPOCH {
            return Err(Error::Exhausted);
        }
        let s = schedule::derive(&self.secret, b"upd", b"");
        Self::new(self.suite, &s, self.epoch + 1)
    }

    fn nonce(&self, dir: u8, seq: u64) -> [u8; 12] {
        let mut n = *self.iv;
        let e = (u32::from(dir & 1) << 31) | self.epoch;
        for (b, x) in n[..4].iter_mut().zip(e.to_be_bytes()) {
            *b ^= x;
        }
        for (b, x) in n[4..].iter_mut().zip(seq.to_be_bytes()) {
            *b ^= x;
        }
        n
    }

    /// Overwrite the secret and IV with zeros and replace the AEAD key
    /// with zeros (the API handle wipes the key it held).
    fn wipe(&mut self) {
        self.secret.zeroize();
        self.iv.zeroize();
        let zero = [0u8; 32];
        let _ = self.tfm.setkey(&zero[..self.suite.key_len()]);
    }

    fn material(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.secret[..]);
        out.extend_from_slice(&self.iv[..]);
    }
}

/// Sending side of one direction.
pub(super) struct TxState {
    keys: TrafficKeys,
    dir: u8,
    seq: u64,
    rekey_after: u64,
}

impl TxState {
    pub(super) fn new(keys: TrafficKeys, dir: u8, rekey_after: u64) -> Self {
        Self {
            keys,
            dir,
            seq: 0,
            rekey_after: rekey_after.max(1),
        }
    }

    /// Current key epoch.
    pub(super) fn epoch(&self) -> u32 {
        self.keys.epoch
    }

    /// Seal `payload` as one record of type `ctype`. Ratchets to the
    /// next epoch first when this epoch has sealed `rekey_after`
    /// records. The sequence number is consumed even if sealing fails,
    /// so a nonce is never offered twice.
    pub(super) fn seal(&mut self, ctype: ContentType, payload: &[u8]) -> Result<Frame, Error> {
        if payload.len() > MAX_MESSAGE {
            return Err(Error::TooLarge);
        }
        if self.seq >= self.rekey_after {
            // The old keys drop here: `Zeroizing` and the API handle
            // wipe them.
            self.keys = self.keys.next()?;
            self.seq = 0;
        }
        let hdr = RecordHeader {
            ctype: ctype as u8,
            dir: self.dir,
            epoch: self.keys.epoch,
            seq: self.seq,
            len: payload.len() as u32,
        };
        self.seq += 1;
        let nonce = self.keys.nonce(hdr.dir, hdr.seq);
        let mut sealed = api::run_sync(self.keys.tfm.seal(
            &nonce,
            hdr.aad().to_vec(),
            payload.to_vec(),
        ))
        .map_err(Error::Crypto)?;
        if sealed.len() != payload.len() + TAG_LEN {
            return Err(Error::Crypto(ApiError::Hardware));
        }
        if payload.len() <= INLINE_MAX {
            let mut body = [0u8; INLINE_MAX + TAG_LEN];
            body[..sealed.len()].copy_from_slice(&sealed);
            Ok(Frame::Inline(InlineRecord { hdr, body }))
        } else {
            let mut tag = [0u8; TAG_LEN];
            tag.copy_from_slice(&sealed[payload.len()..]);
            sealed.truncate(payload.len());
            Ok(Frame::Bulk(BulkRecord {
                hdr,
                tag,
                body: sealed,
            }))
        }
    }

    pub(super) fn wipe(&mut self) {
        self.keys.wipe();
    }

    pub(super) fn material(&self, out: &mut Vec<u8>) {
        self.keys.material(out);
    }
}

/// Receiving side of one direction.
pub(super) struct RxState {
    keys: TrafficKeys,
    dir: u8,
    window: ReplayWindow,
}

impl RxState {
    pub(super) fn new(keys: TrafficKeys, dir: u8) -> Self {
        Self {
            keys,
            dir,
            window: ReplayWindow::new(),
        }
    }

    /// Current key epoch.
    pub(super) fn epoch(&self) -> u32 {
        self.keys.epoch
    }

    /// Open one protected record. Returns its content type byte and
    /// plaintext. A record of the current epoch must pass the replay
    /// window; a record of the next epoch ratchets the receive keys,
    /// but only once it authenticates. Nothing changes on any error.
    pub(super) fn open(&mut self, frame: Frame) -> Result<(u8, Zeroizing<Vec<u8>>), Error> {
        let (hdr, sealed) = match frame {
            Frame::Inline(r) => {
                let n = r.hdr.len as usize;
                if n > INLINE_MAX {
                    return Err(Error::Decode);
                }
                (r.hdr, r.body[..n + TAG_LEN].to_vec())
            }
            Frame::Bulk(mut r) => {
                if r.hdr.len as usize != r.body.len() || r.body.len() > MAX_MESSAGE {
                    return Err(Error::Decode);
                }
                r.body.extend_from_slice(&r.tag);
                (r.hdr, r.body)
            }
            Frame::Hello(_) => return Err(Error::Unexpected),
        };
        if hdr.dir != self.dir {
            return Err(Error::Direction);
        }
        let aad = hdr.aad().to_vec();
        let open = |keys: &TrafficKeys, sealed: Vec<u8>, aad: Vec<u8>| {
            let nonce = keys.nonce(hdr.dir, hdr.seq);
            api::run_sync(keys.tfm.open(&nonce, aad, sealed))
                .map(Zeroizing::new)
                .map_err(|e| match e {
                    ApiError::Auth => Error::Auth,
                    e => Error::Crypto(e),
                })
        };
        let pt = if hdr.epoch == self.keys.epoch {
            self.window.check(hdr.seq).map_err(|r| match r {
                Replay::Duplicate => Error::Replay,
                Replay::TooOld => Error::TooOld,
            })?;
            let pt = open(&self.keys, sealed, aad)?;
            self.window.commit(hdr.seq);
            pt
        } else if Some(hdr.epoch) == self.keys.epoch.checked_add(1) {
            let next = self.keys.next()?;
            let pt = open(&next, sealed, aad)?;
            self.keys = next;
            self.window = ReplayWindow::new();
            self.window.commit(hdr.seq);
            pt
        } else {
            return Err(Error::Epoch);
        };
        if pt.len() != hdr.len as usize {
            return Err(Error::Decode);
        }
        Ok((hdr.ctype, pt))
    }

    pub(super) fn wipe(&mut self) {
        self.keys.wipe();
    }

    pub(super) fn material(&self, out: &mut Vec<u8>) {
        self.keys.material(out);
    }
}
