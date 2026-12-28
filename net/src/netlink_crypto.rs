// SPDX-License-Identifier: GPL-2.0-or-later AND (GPL-2.0-only WITH Linux-syscall-note)
// SPDX-FileCopyrightText: NARF contributors
// Copyright (C) 2011 secunet Security Networks AG
// Copyright (C) 2011 Steffen Klassert <steffen.klassert@secunet.com>
// Copyright (c) 2002 James Morris <jmorris@intercode.com.au>
// Copyright (c) 2002 David S. Miller (davem@redhat.com)
// Copyright (c) 2005 Herbert Xu <herbert@gondor.apana.org.au>
// Linux sources for portions of this file:
// - include/uapi/linux/cryptouser.h (GPL-2.0 WITH Linux-syscall-note)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.3-rc4/include/uapi/linux/cryptouser.h
//   Original authors: secunet Security Networks AG, Steffen Klassert
//   (struct crypto_user_alg and struct crypto_report_* layouts,
//   CRYPTO_MSG_*, CRYPTOCFGA_* and CRYPTO_MAX_NAME values)
// - include/linux/crypto.h (GPL-2.0-or-later)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.3-rc4/include/linux/crypto.h
//   Original authors: James Morris, David S. Miller, Herbert Xu
//   (CRYPTO_ALG_TYPE_* and CRYPTO_ALG_* flag values)
// Interface constants and layouts also from include/uapi/linux/netlink.h
// (NETLINK_CRYPTO, NLMSG_*, NLM_F_*, struct nlmsghdr / nlmsgerr / nlattr)
// and include/uapi/asm-generic/errno-base.h / errno.h (all GPL-2.0 WITH
// Linux-syscall-note), and include/linux/errno.h (ENOTSUPP; GPL-2.0).
// Related Linux source (v7.3-rc4): crypto/crypto_user.c,
// include/uapi/linux/cryptouser.h, include/linux/crypto.h,
// net/netlink/af_netlink.c (netlink_rcv_skb, netlink_ack), lib/nlattr.c.
// Modified for NARF. Attribution updated 2026-12-16.
// Linux kernel credits: see LICENSES.md.

//! `NETLINK_CRYPTO` (`crypto_user`): the crypto API registry over netlink.
//!
//! - `CRYPTO_MSG_GETALG` reports one registration (matched by driver name,
//!   else by algorithm name, first in registration order) or, with
//!   `NLM_F_DUMP`, every registration: a `struct crypto_user_alg`, the
//!   priority, and the type's report attribute.
//! - `CRYPTO_MSG_UPDATEALG` changes a driver's priority, taking down the
//!   template instances built on it so they re-form over the new best.
//! - `CRYPTO_MSG_DELALG` deletes a template instance nothing uses.
//! - `CRYPTO_MSG_NEWALG` instantiates a template by name or driver name,
//!   optionally at a given priority.
//! - `CRYPTO_MSG_DELRNG` drops the default RNG instance; NARF keeps none,
//!   so it succeeds with nothing to free.
//! - `CRYPTO_MSG_GETSTAT` is gone from Linux too: `-ENOTSUPP`.
//!
//! The four writes need `CAP_NET_ADMIN` in the initial user namespace held
//! by both the socket's opener and the sender (`netlink_capable`).
//!
//! Each reply is its own datagram, a dump is read in pieces, and errors
//! and requested acknowledgements are `NLMSG_ERROR` as `netlink_ack` builds
//! them (the request echoed unless `NETLINK_CAP_ACK` is set).

extern crate alloc;

use alloc::boxed::Box;
use alloc::vec::Vec;

use narf_crypto::api::{
    user::{self as cuser, UserAlgRecord},
    CryptoError, Kind, TestState,
};

use crate::netlink_dump::{Answer, Callback, Dump, NoSocket, Reader, Skb, Walk};

/// `NETLINK_CRYPTO`.
pub const NETLINK_CRYPTO: u32 = 21;

pub const CRYPTO_MSG_NEWALG: u16 = 0x10;
pub const CRYPTO_MSG_DELALG: u16 = 0x11;
pub const CRYPTO_MSG_UPDATEALG: u16 = 0x12;
pub const CRYPTO_MSG_GETALG: u16 = 0x13;
pub const CRYPTO_MSG_DELRNG: u16 = 0x14;
pub const CRYPTO_MSG_GETSTAT: u16 = 0x15;
const CRYPTO_MSG_MAX: u16 = CRYPTO_MSG_GETSTAT;

pub const CRYPTOCFGA_PRIORITY_VAL: u16 = 1;
pub const CRYPTOCFGA_REPORT_HASH: u16 = 3;
pub const CRYPTOCFGA_REPORT_BLKCIPHER: u16 = 4;
pub const CRYPTOCFGA_REPORT_AEAD: u16 = 5;
pub const CRYPTOCFGA_REPORT_RNG: u16 = 7;
pub const CRYPTOCFGA_REPORT_CIPHER: u16 = 8;
pub const CRYPTOCFGA_REPORT_AKCIPHER: u16 = 9;
pub const CRYPTOCFGA_REPORT_KPP: u16 = 10;
pub const CRYPTOCFGA_REPORT_SIG: u16 = 22;

/// `include/linux/crypto.h` flag bits reported in `cru_flags`.
pub const CRYPTO_ALG_TYPE_MASK: u32 = 0x0000_000f;
pub const CRYPTO_ALG_TYPE_CIPHER: u32 = 0x1;
pub const CRYPTO_ALG_TYPE_AEAD: u32 = 0x3;
pub const CRYPTO_ALG_TYPE_SKCIPHER: u32 = 0x5;
pub const CRYPTO_ALG_TYPE_AKCIPHER: u32 = 0x6;
pub const CRYPTO_ALG_TYPE_SIG: u32 = 0x7;
pub const CRYPTO_ALG_TYPE_KPP: u32 = 0x8;
pub const CRYPTO_ALG_TYPE_RNG: u32 = 0xc;
pub const CRYPTO_ALG_TYPE_AHASH: u32 = 0xf;
pub const CRYPTO_ALG_ASYNC: u32 = 0x80;
pub const CRYPTO_ALG_TESTED: u32 = 0x400;
pub const CRYPTO_ALG_INSTANCE: u32 = 0x800;
pub const CRYPTO_ALG_KERN_DRIVER_ONLY: u32 = 0x1000;

/// `CRYPTO_MAX_NAME`.
pub const CRYPTO_MAX_NAME: usize = 64;
/// `sizeof(struct crypto_user_alg)`: three names and four `__u32`s.
pub const CRYPTO_USER_ALG_LEN: usize = 3 * CRYPTO_MAX_NAME + 16;

const NLMSG_HDRLEN: usize = 16;
const NLA_HDRLEN: usize = 4;
const NLA_TYPE_MASK: u16 = !(0x8000 | 0x4000);
const NLMSG_ERROR: u16 = 2;
#[cfg(any(test, feature = "kernel-test"))]
const NLMSG_DONE: u16 = 3;
/// `NLMSG_MIN_TYPE`: types below it are netlink control messages.
const NLMSG_MIN_TYPE: u16 = 0x10;
const NLM_F_REQUEST: u16 = 0x1;
const NLM_F_MULTI: u16 = 0x2;
const NLM_F_ACK: u16 = 0x4;
const NLM_F_DUMP: u16 = 0x100 | 0x200;
const NLM_F_CAPPED: u16 = 0x100;

const EPERM: i32 = 1;
const ENOENT: i32 = 2;
const EIO: i32 = 5;
const EEXIST: i32 = 17;
const EINVAL: i32 = 22;
const ERANGE: i32 = 34;
const EBADMSG: i32 = 74;
const ELIBBAD: i32 = 80;
const EBUSY: i32 = 16;
const ENOKEY: i32 = 126;
/// The kernel-internal `ENOTSUPP` `crypto_reportstat` returns.
const ENOTSUPP: i32 = 524;

/// What the request is allowed to do, and how acknowledgements look.
#[derive(Copy, Clone, Debug, Default)]
pub struct RequestContext {
    /// `netlink_capable(skb, CAP_NET_ADMIN)`.
    pub admin: bool,
    /// `NETLINK_CAP_ACK` is set on the socket.
    pub cap_ack: bool,
}

fn align(len: usize) -> usize {
    (len + 3) & !3
}

fn frame(kind: u16, flags: u16, seq: u32, payload: &[u8]) -> Vec<u8> {
    let len = NLMSG_HDRLEN + payload.len();
    let mut out = Vec::with_capacity(align(len));
    out.extend_from_slice(&(len as u32).to_ne_bytes());
    out.extend_from_slice(&kind.to_ne_bytes());
    out.extend_from_slice(&flags.to_ne_bytes());
    out.extend_from_slice(&seq.to_ne_bytes());
    out.extend_from_slice(&0u32.to_ne_bytes());
    out.extend_from_slice(payload);
    out.resize(align(len), 0);
    out
}

/// `netlink_ack`: the error (0 for a plain acknowledgement), the request's
/// header, and its payload too for an error on a socket without
/// `NETLINK_CAP_ACK`.
fn ack(err: i32, request: &[u8], cap_ack: bool) -> Vec<u8> {
    let seq = u32::from_ne_bytes([request[8], request[9], request[10], request[11]]);
    let full = err != 0 && !cap_ack;
    let mut payload = Vec::with_capacity(4 + request.len());
    payload.extend_from_slice(&(-err).to_ne_bytes());
    if full {
        payload.extend_from_slice(request);
    } else {
        payload.extend_from_slice(&request[..NLMSG_HDRLEN]);
    }
    frame(
        NLMSG_ERROR,
        if full { 0 } else { NLM_F_CAPPED },
        seq,
        &payload,
    )
}

fn put_attr(out: &mut Vec<u8>, kind: u16, data: &[u8]) {
    let len = NLA_HDRLEN + data.len();
    out.extend_from_slice(&(len as u16).to_ne_bytes());
    out.extend_from_slice(&kind.to_ne_bytes());
    out.extend_from_slice(data);
    out.resize(align(out.len()), 0);
}

/// A `char[CRYPTO_MAX_NAME]` field, `strscpy`-truncated.
fn put_name(out: &mut Vec<u8>, name: &str) {
    let mut field = [0u8; CRYPTO_MAX_NAME];
    let n = name.len().min(CRYPTO_MAX_NAME - 1);
    field[..n].copy_from_slice(&name.as_bytes()[..n]);
    out.extend_from_slice(&field);
}

fn put_u32(out: &mut Vec<u8>, v: usize) {
    out.extend_from_slice(&(v.min(u32::MAX as usize) as u32).to_ne_bytes());
}

/// The `CRYPTO_ALG_TYPE_*` of a kind. NARF's hashes are all reported as
/// `ahash`, as `/proc/crypto` prints them; a KEM has no Linux type.
pub fn type_bits(kind: Kind) -> u32 {
    match kind {
        Kind::Hash => CRYPTO_ALG_TYPE_AHASH,
        Kind::Skcipher => CRYPTO_ALG_TYPE_SKCIPHER,
        Kind::Aead => CRYPTO_ALG_TYPE_AEAD,
        Kind::Sig => CRYPTO_ALG_TYPE_SIG,
        Kind::Kpp => CRYPTO_ALG_TYPE_KPP,
        Kind::Akcipher => CRYPTO_ALG_TYPE_AKCIPHER,
        Kind::Rng => CRYPTO_ALG_TYPE_RNG,
        Kind::Cipher => CRYPTO_ALG_TYPE_CIPHER,
        Kind::Kem => 0,
    }
}

/// `cra_flags` of a registration.
pub fn alg_flags(rec: &UserAlgRecord) -> u32 {
    let mut flags = type_bits(rec.info.kind);
    if rec.state == TestState::Passed {
        flags |= CRYPTO_ALG_TESTED;
    }
    if rec.info.offload {
        flags |= CRYPTO_ALG_ASYNC | CRYPTO_ALG_KERN_DRIVER_ONLY;
    }
    if cuser::is_instance(&rec.info.driver) {
        flags |= CRYPTO_ALG_INSTANCE;
    }
    flags
}

/// `crypto_report_one`: `crypto_user_alg`, the priority, the type's report.
/// `refcnt` is the reference count to report.
fn report_payload(rec: &UserAlgRecord, refcnt: u32) -> Vec<u8> {
    let info = &rec.info;
    let mut out = Vec::with_capacity(CRYPTO_USER_ALG_LEN + 160);
    put_name(&mut out, &info.name);
    put_name(&mut out, &info.driver);
    put_name(&mut out, "kernel");
    out.extend_from_slice(&0u32.to_ne_bytes()); // cru_type
    out.extend_from_slice(&0u32.to_ne_bytes()); // cru_mask
    out.extend_from_slice(&refcnt.to_ne_bytes());
    out.extend_from_slice(&alg_flags(rec).to_ne_bytes());
    put_attr(
        &mut out,
        CRYPTOCFGA_PRIORITY_VAL,
        &info.priority.to_ne_bytes(),
    );
    let min_key = info.key_sizes.iter().min().copied().unwrap_or(0);
    let max_key = info.key_sizes.iter().max().copied().unwrap_or(0);
    let mut report = Vec::with_capacity(144);
    let attr = match info.kind {
        Kind::Hash => {
            put_name(&mut report, "ahash");
            put_u32(&mut report, info.block_size);
            put_u32(&mut report, info.out_size);
            Some(CRYPTOCFGA_REPORT_HASH)
        }
        Kind::Skcipher => {
            put_name(&mut report, "skcipher");
            put_name(&mut report, "<none>");
            put_u32(&mut report, info.block_size);
            put_u32(&mut report, min_key);
            put_u32(&mut report, max_key);
            put_u32(&mut report, info.iv_size);
            Some(CRYPTOCFGA_REPORT_BLKCIPHER)
        }
        Kind::Aead => {
            put_name(&mut report, "aead");
            put_name(&mut report, "<none>");
            put_u32(&mut report, info.block_size);
            put_u32(&mut report, info.out_size);
            put_u32(&mut report, info.iv_size);
            Some(CRYPTOCFGA_REPORT_AEAD)
        }
        Kind::Rng => {
            put_name(&mut report, "rng");
            put_u32(&mut report, info.out_size);
            Some(CRYPTOCFGA_REPORT_RNG)
        }
        Kind::Akcipher => {
            put_name(&mut report, "akcipher");
            Some(CRYPTOCFGA_REPORT_AKCIPHER)
        }
        Kind::Kpp => {
            put_name(&mut report, "kpp");
            Some(CRYPTOCFGA_REPORT_KPP)
        }
        Kind::Sig => {
            put_name(&mut report, "sig");
            Some(CRYPTOCFGA_REPORT_SIG)
        }
        Kind::Cipher => {
            put_name(&mut report, "cipher");
            put_u32(&mut report, info.block_size);
            put_u32(&mut report, min_key);
            put_u32(&mut report, max_key);
            Some(CRYPTOCFGA_REPORT_CIPHER)
        }
        Kind::Kem => None,
    };
    if let Some(attr) = attr {
        put_attr(&mut out, attr, &report);
    }
    out
}

/// The `struct crypto_user_alg` of a request.
struct UserAlg<'a> {
    name: &'a [u8],
    driver: &'a [u8],
    cru_type: u32,
    cru_mask: u32,
}

/// A `char[64]` field up to its NUL, or `None` when it has none
/// (`null_terminated` fails).
fn c_field(field: &[u8]) -> Option<&[u8]> {
    field.iter().position(|&b| b == 0).map(|n| &field[..n])
}

impl<'a> UserAlg<'a> {
    fn parse(payload: &'a [u8]) -> Result<Self, i32> {
        if payload.len() < CRYPTO_USER_ALG_LEN {
            return Err(EINVAL);
        }
        let name = c_field(&payload[..CRYPTO_MAX_NAME]).ok_or(EINVAL)?;
        let driver = c_field(&payload[CRYPTO_MAX_NAME..2 * CRYPTO_MAX_NAME]).ok_or(EINVAL)?;
        let word = |at: usize| {
            u32::from_ne_bytes([
                payload[at],
                payload[at + 1],
                payload[at + 2],
                payload[at + 3],
            ])
        };
        Ok(UserAlg {
            name,
            driver,
            cru_type: word(3 * CRYPTO_MAX_NAME),
            cru_mask: word(3 * CRYPTO_MAX_NAME + 4),
        })
    }

    /// `crypto_alg_match`: the first registration (in registration order)
    /// whose flags pass the type/mask filter and whose driver name — or,
    /// when no driver is given and `exact` is false, whose algorithm name —
    /// matches.
    fn find(&self, exact: bool) -> Option<UserAlgRecord> {
        cuser::registered().into_iter().find(|rec| {
            if (alg_flags(rec) ^ self.cru_type) & self.cru_mask != 0 {
                return false;
            }
            if !self.driver.is_empty() {
                rec.info.driver.as_bytes() == self.driver
            } else {
                !exact && rec.info.name.as_bytes() == self.name
            }
        })
    }
}

fn crypto_errno(e: CryptoError) -> i32 {
    match e {
        CryptoError::NotFound => ENOENT,
        CryptoError::BadKey | CryptoError::BadIv | CryptoError::BadLength => EINVAL,
        CryptoError::Auth => EBADMSG,
        CryptoError::Duplicate => EEXIST,
        CryptoError::SelfTest => ELIBBAD,
        CryptoError::NoKey => ENOKEY,
        CryptoError::Hardware | CryptoError::Entropy => EIO,
    }
}

/// The `CRYPTOCFGA_PRIORITY_VAL` attribute after the fixed header, parsed
/// as `nlmsg_parse_deprecated` does: unknown attributes and trailing bytes
/// are ignored, a `u32` shorter than four bytes is `ERANGE`.
fn priority_attr(attrs: &[u8]) -> Result<Option<u32>, i32> {
    let mut priority = None;
    let mut rest = attrs;
    while rest.len() >= NLA_HDRLEN {
        let len = u16::from_ne_bytes([rest[0], rest[1]]) as usize;
        let kind = u16::from_ne_bytes([rest[2], rest[3]]) & NLA_TYPE_MASK;
        if len < NLA_HDRLEN || len > rest.len() {
            break;
        }
        if kind == CRYPTOCFGA_PRIORITY_VAL {
            let data = &rest[NLA_HDRLEN..len];
            if data.len() < 4 {
                return Err(ERANGE);
            }
            priority = Some(u32::from_ne_bytes([data[0], data[1], data[2], data[3]]));
        }
        rest = &rest[align(len).min(rest.len())..];
    }
    Ok(priority)
}

/// Kinds whose type bits pass a request's `cru_type` / `cru_mask`.
fn kinds_for(cru_type: u32, cru_mask: u32) -> impl Iterator<Item = Kind> {
    [
        Kind::Hash,
        Kind::Skcipher,
        Kind::Aead,
        Kind::Sig,
        Kind::Kpp,
        Kind::Akcipher,
        Kind::Rng,
        Kind::Kem,
        Kind::Cipher,
    ]
    .into_iter()
    .filter(move |k| (type_bits(*k) ^ cru_type) & cru_mask & CRYPTO_ALG_TYPE_MASK == 0)
}

/// `crypto_dump_report`.
struct Registrations {
    seq: u32,
    place: cuser::RegisteredPlace,
}

impl Walk for Registrations {
    fn min_dump_alloc(&self) -> usize {
        // A registration with its algorithms.
        8192
    }

    fn pass(&mut self, skb: &mut Skb, _cb: &mut Callback, reader: &dyn Reader) -> Result<(), i32> {
        loop {
            let records = cuser::registered_behind(&self.place);
            if records.is_empty() {
                return Ok(());
            }
            for (at, rec) in records {
                // It walks the list without taking a reference: the
                // registration's own plus the users'.
                let refcnt = rec.users.saturating_add(1);
                let report = report_payload(&rec, refcnt);
                let message = frame(CRYPTO_MSG_GETALG, NLM_F_MULTI, self.seq, &report);
                skb.put(&message, 0)?;
                self.place = at;
            }
            reader.cond_resched();
        }
    }
}

/// One request's outcome: replies to queue, then the status `netlink_ack`
/// reports.
fn handle(request: &[u8], ctx: RequestContext, out: &mut Vec<Vec<u8>>) -> i32 {
    let kind = u16::from_ne_bytes([request[4], request[5]]);
    let flags = u16::from_ne_bytes([request[6], request[7]]);
    let seq = u32::from_ne_bytes([request[8], request[9], request[10], request[11]]);
    if flags & NLM_F_REQUEST == 0 || kind < NLMSG_MIN_TYPE {
        return 0;
    }
    if kind > CRYPTO_MSG_MAX {
        return EINVAL;
    }
    let payload = &request[NLMSG_HDRLEN..];
    let hdrlen = if kind == CRYPTO_MSG_DELRNG {
        0
    } else {
        CRYPTO_USER_ALG_LEN
    };
    if payload.len() < hdrlen {
        return EINVAL;
    }
    let priority = match priority_attr(&payload[align(hdrlen).min(payload.len())..]) {
        Ok(p) => p,
        Err(e) => return e,
    };
    match kind {
        CRYPTO_MSG_GETALG => report(payload, seq, out),
        CRYPTO_MSG_UPDATEALG => update(payload, priority, ctx),
        CRYPTO_MSG_DELALG => delete(payload, ctx),
        CRYPTO_MSG_NEWALG => add(payload, priority, ctx),
        // `crypto_del_default_rng`: NARF keeps no default-RNG instance, so
        // there is nothing in use and nothing to free.
        CRYPTO_MSG_DELRNG if !ctx.admin => EPERM,
        CRYPTO_MSG_DELRNG => 0,
        _ => ENOTSUPP,
    }
}

/// `crypto_report`.
fn report(payload: &[u8], seq: u32, out: &mut Vec<Vec<u8>>) -> i32 {
    let alg = match UserAlg::parse(payload) {
        Ok(a) => a,
        Err(e) => return e,
    };
    let Some(rec) = alg.find(false) else {
        return ENOENT;
    };
    // The registration's reference, the users', and the one the match
    // itself holds while it reports.
    let refcnt = rec.users.saturating_add(2);
    out.push(frame(
        CRYPTO_MSG_GETALG,
        0,
        seq,
        &report_payload(&rec, refcnt),
    ));
    0
}

/// `crypto_update_alg`.
fn update(payload: &[u8], priority: Option<u32>, ctx: RequestContext) -> i32 {
    if !ctx.admin {
        return EPERM;
    }
    let alg = match UserAlg::parse(payload) {
        Ok(a) => a,
        Err(e) => return e,
    };
    if priority.is_some() && alg.driver.is_empty() {
        return EINVAL;
    }
    let Some(rec) = alg.find(true) else {
        return ENOENT;
    };
    // Without a priority this still takes down the instances built on the
    // driver (`crypto_remove_spawns`).
    match cuser::set_priority(&rec.info.driver, priority.unwrap_or(rec.info.priority)) {
        Ok(()) => 0,
        Err(e) => crypto_errno(e),
    }
}

/// `crypto_del_alg`.
fn delete(payload: &[u8], ctx: RequestContext) -> i32 {
    if !ctx.admin {
        return EPERM;
    }
    let alg = match UserAlg::parse(payload) {
        Ok(a) => a,
        Err(e) => return e,
    };
    let Some(rec) = alg.find(true) else {
        return ENOENT;
    };
    // Only template instances can go: a core algorithm stays registered
    // for the life of the kernel.
    if !cuser::is_instance(&rec.info.driver) {
        return EINVAL;
    }
    match cuser::unregister_unused(&rec.info.driver) {
        Some(true) => 0,
        Some(false) => EBUSY,
        None => ENOENT,
    }
}

/// `crypto_add_alg`.
fn add(payload: &[u8], priority: Option<u32>, ctx: RequestContext) -> i32 {
    if !ctx.admin {
        return EPERM;
    }
    let alg = match UserAlg::parse(payload) {
        Ok(a) => a,
        Err(e) => return e,
    };
    let exact = !alg.driver.is_empty();
    if priority.is_some() && !exact {
        return EINVAL;
    }
    if alg.find(exact).is_some() {
        return EEXIST;
    }
    let name = if exact { alg.driver } else { alg.name };
    let Ok(name) = core::str::from_utf8(name) else {
        return ENOENT;
    };
    let mut result = Err(CryptoError::NotFound);
    for kind in kinds_for(alg.cru_type, alg.cru_mask) {
        result = cuser::instantiate(name, Some(kind));
        if !matches!(result, Err(CryptoError::NotFound)) {
            break;
        }
    }
    let info = match result {
        Ok(info) => info,
        Err(e) => return crypto_errno(e),
    };
    match priority {
        Some(p) => match cuser::set_priority(&info.driver, p) {
            Ok(()) => 0,
            Err(e) => crypto_errno(e),
        },
        None => 0,
    }
}

/// Handle every netlink message in one `NETLINK_CRYPTO` datagram, as
/// `netlink_rcv_skb` walks an skb: a header shorter than `NLMSG_HDRLEN` or
/// longer than what is left ends the walk silently.
pub fn build_replies(datagram: &[u8], ctx: RequestContext) -> Vec<Vec<u8>> {
    let mut out = Vec::new();
    let mut rest = datagram;
    while rest.len() >= NLMSG_HDRLEN {
        let len = u32::from_ne_bytes([rest[0], rest[1], rest[2], rest[3]]) as usize;
        if len < NLMSG_HDRLEN || len > rest.len() {
            break;
        }
        out.append(&mut answer(&rest[..len], ctx).into_messages(false, &NoSocket));
        rest = &rest[align(len).min(rest.len())..];
    }
    out
}

/// The answer to `request`, one whole message, with or without its padding.
pub fn answer(request: &[u8], ctx: RequestContext) -> Answer {
    let len = u32::from_ne_bytes([request[0], request[1], request[2], request[3]]) as usize;
    let request = &request[..len.clamp(NLMSG_HDRLEN, request.len())];
    let kind = u16::from_ne_bytes([request[4], request[5]]);
    let flags = u16::from_ne_bytes([request[6], request[7]]);
    if kind == CRYPTO_MSG_GETALG && flags & NLM_F_REQUEST != 0 && flags & NLM_F_DUMP != 0 {
        let seq = u32::from_ne_bytes([request[8], request[9], request[10], request[11]]);
        let place = cuser::RegisteredPlace::default();
        return Answer::Dump(Dump::new(seq, Box::new(Registrations { seq, place })));
    }
    let mut out = Vec::new();
    let err = handle(request, ctx, &mut out);
    if flags & NLM_F_ACK != 0 || err != 0 {
        out.push(ack(err, request, ctx.cap_ack));
    }
    Answer::Messages(out)
}

/// Build a request: `struct crypto_user_alg` naming `name` / `driver`, plus
/// a `CRYPTOCFGA_PRIORITY_VAL` when `priority` is given. For tests and
/// in-kernel clients.
pub fn request(
    kind: u16,
    flags: u16,
    seq: u32,
    name: &str,
    driver: &str,
    priority: Option<u32>,
) -> Vec<u8> {
    let mut payload = Vec::with_capacity(CRYPTO_USER_ALG_LEN + 8);
    put_name(&mut payload, name);
    put_name(&mut payload, driver);
    put_name(&mut payload, "");
    payload.extend_from_slice(&[0u8; 16]);
    if let Some(p) = priority {
        put_attr(&mut payload, CRYPTOCFGA_PRIORITY_VAL, &p.to_ne_bytes());
    }
    frame(kind, flags | NLM_F_REQUEST, seq, &payload)
}

/// A parsed `CRYPTO_MSG_GETALG` reply.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Report {
    pub name: alloc::string::String,
    pub driver: alloc::string::String,
    pub module: alloc::string::String,
    pub refcnt: u32,
    pub flags: u32,
    pub priority: Option<u32>,
    /// The report attribute's type and payload.
    pub report: Option<(u16, Vec<u8>)>,
}

/// Parse one `CRYPTO_MSG_GETALG` message (header included).
pub fn parse_report(msg: &[u8]) -> Option<Report> {
    let len = u32::from_ne_bytes(msg.get(0..4)?.try_into().ok()?) as usize;
    if u16::from_ne_bytes(msg.get(4..6)?.try_into().ok()?) != CRYPTO_MSG_GETALG
        || len > msg.len()
        || len < NLMSG_HDRLEN + CRYPTO_USER_ALG_LEN
    {
        return None;
    }
    let body = &msg[NLMSG_HDRLEN..len];
    let text =
        |f: &[u8]| alloc::string::String::from_utf8_lossy(c_field(f).unwrap_or(f)).into_owned();
    let word = |at: usize| u32::from_ne_bytes([body[at], body[at + 1], body[at + 2], body[at + 3]]);
    let mut out = Report {
        name: text(&body[..CRYPTO_MAX_NAME]),
        driver: text(&body[CRYPTO_MAX_NAME..2 * CRYPTO_MAX_NAME]),
        module: text(&body[2 * CRYPTO_MAX_NAME..3 * CRYPTO_MAX_NAME]),
        refcnt: word(3 * CRYPTO_MAX_NAME + 8),
        flags: word(3 * CRYPTO_MAX_NAME + 12),
        priority: None,
        report: None,
    };
    let mut rest = &body[CRYPTO_USER_ALG_LEN..];
    while rest.len() >= NLA_HDRLEN {
        let alen = u16::from_ne_bytes([rest[0], rest[1]]) as usize;
        let kind = u16::from_ne_bytes([rest[2], rest[3]]) & NLA_TYPE_MASK;
        if alen < NLA_HDRLEN || alen > rest.len() {
            break;
        }
        let data = &rest[NLA_HDRLEN..alen];
        if kind == CRYPTOCFGA_PRIORITY_VAL && data.len() >= 4 {
            out.priority = Some(u32::from_ne_bytes([data[0], data[1], data[2], data[3]]));
        } else {
            out.report = Some((kind, data.to_vec()));
        }
        rest = &rest[align(alen).min(rest.len())..];
    }
    Some(out)
}

#[cfg(any(test, feature = "kernel-test"))]
#[path = "netlink_crypto_tests.rs"]
mod tests;
