// SPDX-License-Identifier: GPL-2.0-only
// SPDX-FileCopyrightText: NARF contributors
// Copyright (C) 2002 David S. Miller (davem@redhat.com)
// Copyright (c) 2002 James Morris <jmorris@intercode.com.au>
// Copyright (c) 2015 secunet Security Networks AG
// Linux sources for portions of this file:
// - net/xfrm/xfrm_user.c (GPL-2.0-only)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.3-rc4/net/xfrm/xfrm_user.c
//   Original authors: David S. Miller; changes by Mitsuru KANDA (USAGI), Kazunori MIYAZAWA (USAGI), Kunihiro Ishiguro
// - net/xfrm/xfrm_algo.c (GPL-2.0-or-later)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.3-rc4/net/xfrm/xfrm_algo.c
//   Original authors: James Morris
// - net/xfrm/xfrm_device.c (GPL-2.0-or-later)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.3-rc4/net/xfrm/xfrm_device.c
//   Original authors: Steffen Klassert <steffen.klassert@secunet.com>
// Modified for NARF. Attribution updated 2026-12-17.
// License texts are in the repository LICENSES directory.

//! `NETLINK_XFRM` (protocol 6): the key-manager interface `ip xfrm`,
//! strongSwan's kernel-netlink plugin and libreswan's XFRM back end use.
//!
//! [`answer`] takes one message from a socket and returns what to queue on
//! it: replies, errors and acks in `netlink_ack`'s shape, or a dump. Kernel events go out through
//! [`super::multicast`] to the `XFRMNLGRP_*` groups. Every request needs
//! `CAP_NET_ADMIN` (`-EPERM` otherwise), `GET`s included. Built as with
//! `CONFIG_XFRM_SUB_POLICY` (`XFRMA_POLICY_TYPE` takes main and sub
//! policies and is reported on every policy message) and
//! `CONFIG_XFRM_MIGRATE` (`XFRM_MSG_MIGRATE`, `XFRM_MSG_MIGRATE_STATE`;
//! see [`super::migrate`]).

use alloc::boxed::Box;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;

use zeroize::Zeroizing;

use super::algo::{by_name, AlgKind, AlgSpec};
use super::device::UserOffload;
use super::policy::{validate_tmpls, verify_policy_info, XfrmPolicy, XfrmTmpl};
use super::state::*;
use super::uapi::*;
use super::NetXfrm;
use crate::netlink_dump::{Answer, Callback, Dump, NoSocket, Reader, Skb, Walk};

const NLMSG_HDRLEN: usize = 16;
const NLMSG_ERROR: u16 = 2;
const NLMSG_MIN_TYPE: u16 = 0x10;
const NLM_F_MULTI: u16 = 0x02;
const NLM_F_ACK: u16 = 0x04;
const NLM_F_DUMP: u16 = 0x300;
const NLM_F_REPLACE: u16 = 0x100;
const NLM_F_CAPPED: u16 = 0x100;
const NLA_TYPE_MASK: u16 = 0x3fff;

const ERANGE: i32 = 34;
const EAFNOSUPPORT: i32 = 97;

fn align4(n: usize) -> usize {
    (n + 3) & !3
}

/// A netlink message under construction (`nlmsg_put` … `nlmsg_end`).
struct Msg(Vec<u8>);

impl Msg {
    fn new(ty: u16, flags: u16, seq: u32, pid: u32, payload: &[u8]) -> Self {
        let mut v = Vec::with_capacity(NLMSG_HDRLEN + align4(payload.len()) + 64);
        v.extend_from_slice(&0u32.to_ne_bytes());
        v.extend_from_slice(&ty.to_ne_bytes());
        v.extend_from_slice(&flags.to_ne_bytes());
        v.extend_from_slice(&seq.to_ne_bytes());
        v.extend_from_slice(&pid.to_ne_bytes());
        v.extend_from_slice(payload);
        v.resize(NLMSG_HDRLEN + align4(payload.len()), 0);
        Msg(v)
    }
    /// `nla_put`.
    fn attr(&mut self, ty: u16, data: &[u8]) -> &mut Self {
        let len = 4 + data.len();
        self.0.extend_from_slice(&(len as u16).to_ne_bytes());
        self.0.extend_from_slice(&ty.to_ne_bytes());
        self.0.extend_from_slice(data);
        let pad = align4(len) - len;
        self.0.extend(core::iter::repeat_n(0u8, pad));
        self
    }
    fn u32(&mut self, ty: u16, v: u32) -> &mut Self {
        self.attr(ty, &v.to_ne_bytes())
    }
    fn finish(mut self) -> Vec<u8> {
        let len = self.0.len() as u32;
        self.0[..4].copy_from_slice(&len.to_ne_bytes());
        self.0
    }
}

/// `netlink_ack`: an error echoes the whole request, an ack (`err == 0`)
/// only its header (`NLM_F_CAPPED`).
fn ack(err: i32, req: &[u8], portid: u32) -> Vec<u8> {
    let seq = rd_u32(req, 8);
    let echo = if err == 0 { &req[..NLMSG_HDRLEN] } else { req };
    let flags = if err == 0 { NLM_F_CAPPED } else { 0 };
    let mut body = Vec::with_capacity(4 + echo.len());
    body.extend_from_slice(&(-err).to_ne_bytes());
    body.extend_from_slice(echo);
    let len = (NLMSG_HDRLEN + body.len()) as u32;
    let mut v = Vec::with_capacity(len as usize);
    v.extend_from_slice(&len.to_ne_bytes());
    v.extend_from_slice(&NLMSG_ERROR.to_ne_bytes());
    v.extend_from_slice(&flags.to_ne_bytes());
    v.extend_from_slice(&seq.to_ne_bytes());
    v.extend_from_slice(&portid.to_ne_bytes());
    v.extend_from_slice(&body);
    v
}

/// Parsed attributes (`nlmsg_parse_deprecated` against `xfrma_policy`):
/// the last occurrence of each type wins.
struct Attrs<'a>([Option<&'a [u8]>; XFRMA_MAX as usize + 1]);

/// `xfrma_policy`: the minimum payload of each attribute; `strict`
/// attributes (from `XFRMA_SA_DIR` on) need the exact length.
fn attr_min(ty: u16) -> usize {
    match ty {
        XFRMA_SA => USERSA_INFO_LEN,
        XFRMA_POLICY => USERPOLICY_INFO_LEN,
        XFRMA_LASTUSED => 8,
        XFRMA_ALG_AUTH_TRUNC => ALGO_AUTH_LEN,
        XFRMA_ALG_AEAD => ALGO_AEAD_LEN,
        XFRMA_ALG_AUTH | XFRMA_ALG_CRYPT | XFRMA_ALG_COMP => ALGO_LEN,
        XFRMA_ENCAP => ENCAP_TMPL_LEN,
        XFRMA_TMPL => USER_TMPL_LEN,
        XFRMA_SEC_CTX => 8,
        XFRMA_LTIME_VAL => LIFETIME_CUR_LEN,
        XFRMA_REPLAY_VAL => REPLAY_STATE_LEN,
        XFRMA_SRCADDR | XFRMA_COADDR => 16,
        XFRMA_POLICY_TYPE => USERPOLICY_TYPE_LEN,
        XFRMA_MIGRATE => USER_MIGRATE_LEN,
        XFRMA_KMADDRESS => USER_KMADDRESS_LEN,
        XFRMA_MARK => MARK_LEN,
        XFRMA_REPLAY_ESN_VAL => REPLAY_STATE_ESN_LEN,
        XFRMA_PROTO => 1,
        XFRMA_ADDRESS_FILTER => ADDRESS_FILTER_LEN,
        XFRMA_OFFLOAD_DEV => USER_OFFLOAD_LEN,
        XFRMA_SA_DIR => 1,
        XFRMA_IPTFS_REORDER_WINDOW => 2,
        XFRMA_IPTFS_DONT_FRAG => 0,
        XFRMA_REPLAY_THRESH
        | XFRMA_ETIMER_THRESH
        | XFRMA_TFCPAD
        | XFRMA_SA_EXTRA_FLAGS
        | XFRMA_SET_MARK
        | XFRMA_SET_MARK_MASK
        | XFRMA_IF_ID
        | XFRMA_MTIMER_THRESH
        | XFRMA_NAT_KEEPALIVE_INTERVAL
        | XFRMA_SA_PCPU
        | XFRMA_IPTFS_DROP_TIME
        | XFRMA_IPTFS_INIT_DELAY
        | XFRMA_IPTFS_MAX_QSIZE
        | XFRMA_IPTFS_PKT_SIZE => 4,
        _ => 0,
    }
}

impl<'a> Attrs<'a> {
    fn parse(mut b: &'a [u8]) -> Result<Self, i32> {
        let mut out = [None; XFRMA_MAX as usize + 1];
        while b.len() >= 4 {
            let len = usize::from(rd_u16(b, 0));
            let ty = rd_u16(b, 2) & NLA_TYPE_MASK;
            if len < 4 || len > b.len() {
                break;
            }
            let data = &b[4..len];
            if ty != 0 && ty <= XFRMA_MAX {
                if data.len() < attr_min(ty) {
                    return Err(ERANGE);
                }
                if ty >= XFRMA_SA_DIR && data.len() != attr_min(ty) {
                    return Err(EINVAL);
                }
                if ty == XFRMA_SA_DIR && !(1..=2).contains(&data[0]) {
                    return Err(ERANGE);
                }
                out[usize::from(ty)] = Some(data);
            }
            b = &b[align4(len).min(b.len())..];
        }
        Ok(Attrs(out))
    }
    fn get(&self, ty: u16) -> Option<&'a [u8]> {
        self.0[usize::from(ty)]
    }
    fn has(&self, ty: u16) -> bool {
        self.get(ty).is_some()
    }
    fn u32(&self, ty: u16) -> Option<u32> {
        self.get(ty).map(|d| rd_u32(d, 0))
    }
    fn u8(&self, ty: u16) -> Option<u8> {
        self.get(ty).map(|d| d[0])
    }
    /// `xfrm_mark_get`.
    fn mark(&self) -> Mark {
        self.get(XFRMA_MARK).map(Mark::parse).unwrap_or_default()
    }
}

/// `xfrm_msg_min`.
fn msg_min(ty: u16) -> Option<usize> {
    Some(match ty {
        XFRM_MSG_NEWSA | XFRM_MSG_UPDSA => USERSA_INFO_LEN,
        XFRM_MSG_DELSA | XFRM_MSG_GETSA => USERSA_ID_LEN,
        XFRM_MSG_NEWPOLICY | XFRM_MSG_UPDPOLICY => USERPOLICY_INFO_LEN,
        XFRM_MSG_DELPOLICY | XFRM_MSG_GETPOLICY | XFRM_MSG_MIGRATE => USERPOLICY_ID_LEN,
        XFRM_MSG_ALLOCSPI => USERSPI_INFO_LEN,
        XFRM_MSG_ACQUIRE => USER_ACQUIRE_LEN,
        XFRM_MSG_EXPIRE => USER_EXPIRE_LEN,
        XFRM_MSG_POLEXPIRE => USER_POLEXPIRE_LEN,
        XFRM_MSG_FLUSHSA => USERSA_FLUSH_LEN,
        XFRM_MSG_FLUSHPOLICY => 0,
        XFRM_MSG_NEWAE | XFRM_MSG_GETAE => AEVENT_ID_LEN,
        XFRM_MSG_REPORT => USER_REPORT_LEN,
        XFRM_MSG_GETSADINFO | XFRM_MSG_NEWSPDINFO | XFRM_MSG_GETSPDINFO => 4,
        XFRM_MSG_MAPPING => USER_MAPPING_LEN,
        XFRM_MSG_SETDEFAULT | XFRM_MSG_GETDEFAULT => USERPOLICY_DEFAULT_LEN,
        XFRM_MSG_NEWSADINFO => 0,
        XFRM_MSG_MIGRATE_STATE => USER_MIGRATE_STATE_LEN,
        _ => return None,
    })
}

/// One request's context.
struct Req<'a> {
    n: Arc<NetXfrm>,
    ty: u16,
    flags: u16,
    seq: u32,
    /// `nlh->nlmsg_pid`: what notifications carry (`c.portid`).
    req_pid: u32,
    /// The socket's port id: what direct replies carry.
    portid: u32,
    body: &'a [u8],
    attrs: Attrs<'a>,
}

/// The messages that answer one datagram on a `NETLINK_XFRM` socket: those of
/// [`answer`] for each message in it.
pub fn handle(net_ns_id: u64, admin: bool, portid: u32, datagram: &[u8]) -> Vec<Vec<u8>> {
    let mut out = Vec::new();
    let mut b = datagram;
    while b.len() >= NLMSG_HDRLEN {
        let len = rd_u32(b, 0) as usize;
        if len < NLMSG_HDRLEN || len > b.len() {
            break;
        }
        let answer = answer(net_ns_id, admin, portid, &b[..len]);
        out.append(&mut answer.into_messages(false, &NoSocket));
        b = &b[align4(len).min(b.len())..];
    }
    out
}

/// The answer to `request`, one whole message, on a `NETLINK_XFRM` socket in
/// `net_ns_id`. `admin`: the sender may use `CAP_NET_ADMIN` in the namespace.
pub fn answer(net_ns_id: u64, admin: bool, portid: u32, request: &[u8]) -> Answer {
    let len = rd_u32(request, 0) as usize;
    let msg = &request[..len.clamp(NLMSG_HDRLEN, request.len())];
    let mut out = Vec::new();
    let result = if rd_u16(msg, 4) < NLMSG_MIN_TYPE {
        Ok(None)
    } else {
        rcv_msg(net_ns_id, admin, portid, msg, &mut out)
    };
    match result {
        Ok(Some(dump)) => return Answer::Dump(dump),
        Err(e) => out.push(ack(e, msg, portid)),
        Ok(None) if rd_u16(msg, 6) & NLM_F_ACK != 0 => out.push(ack(0, msg, portid)),
        Ok(None) => {}
    }
    Answer::Messages(out)
}

/// `xfrm_user_rcv_msg`: replies go to `out`. A dump, which `NLMSG_DONE` ends
/// instead of an ack, is returned.
fn rcv_msg(
    net_ns_id: u64,
    admin: bool,
    portid: u32,
    msg: &[u8],
    out: &mut Vec<Vec<u8>>,
) -> Result<Option<Box<Dump>>, i32> {
    let ty = rd_u16(msg, 4);
    if ty > XFRM_MSG_MAX {
        return Err(EINVAL);
    }
    if !admin {
        return Err(EPERM);
    }
    let flags = rd_u16(msg, 6);
    let seq = rd_u32(msg, 8);
    let req_pid = rd_u32(msg, 12);
    let n = super::net(net_ns_id);
    let payload = &msg[NLMSG_HDRLEN..];
    if (ty == XFRM_MSG_GETSA || ty == XFRM_MSG_GETPOLICY) && flags & NLM_F_DUMP == NLM_F_DUMP {
        // `xfrm_dump_sa` parses `XFRMA_ADDRESS_FILTER` / `XFRMA_PROTO`
        // right after the header (`nlmsg_parse_deprecated(nlh, 0, …)`).
        let attrs = Attrs::parse(payload).unwrap_or(Attrs([None; XFRMA_MAX as usize + 1]));
        let walk: Box<dyn Walk> = if ty == XFRM_MSG_GETSA {
            Box::new(Sas::new(n, seq, &attrs))
        } else {
            Box::new(Policies {
                n,
                seq,
                place: PolicyPlace::Table(u64::MAX),
            })
        };
        return Ok(Some(Dump::new(seq, walk)));
    }
    let min = msg_min(ty).ok_or(EINVAL)?;
    if payload.len() < min {
        return Err(EINVAL);
    }
    let attrs = Attrs::parse(&payload[align4(min).min(payload.len())..])?;
    // `xfrm_reject_unused_attr`.
    if attrs.has(XFRMA_SA_DIR) && !matches!(ty, XFRM_MSG_NEWSA | XFRM_MSG_UPDSA | XFRM_MSG_ALLOCSPI)
    {
        return Err(EINVAL);
    }
    if attrs.has(XFRMA_SA_PCPU)
        && !matches!(
            ty,
            XFRM_MSG_NEWSA | XFRM_MSG_UPDSA | XFRM_MSG_ALLOCSPI | XFRM_MSG_ACQUIRE
        )
    {
        return Err(EINVAL);
    }
    if ty == XFRM_MSG_MIGRATE_STATE
        && (1..=XFRMA_MAX).any(|t| {
            attrs.has(t)
                && !matches!(
                    t,
                    XFRMA_MARK
                        | XFRMA_ENCAP
                        | XFRMA_OFFLOAD_DEV
                        | XFRMA_SET_MARK
                        | XFRMA_SET_MARK_MASK
                        | XFRMA_MTIMER_THRESH
                        | XFRMA_NAT_KEEPALIVE_INTERVAL
                )
        })
    {
        return Err(EINVAL);
    }
    let r = Req {
        n,
        ty,
        flags,
        seq,
        req_pid,
        portid,
        body: payload,
        attrs,
    };
    let res = match ty {
        XFRM_MSG_NEWSA | XFRM_MSG_UPDSA => add_sa(&r),
        XFRM_MSG_DELSA => del_sa(&r),
        XFRM_MSG_GETSA => get_sa(&r, out),
        XFRM_MSG_NEWPOLICY | XFRM_MSG_UPDPOLICY => add_policy(&r),
        XFRM_MSG_DELPOLICY | XFRM_MSG_GETPOLICY => get_policy(&r, out),
        XFRM_MSG_ALLOCSPI => alloc_spi(&r, out),
        XFRM_MSG_ACQUIRE => add_acquire(&r),
        XFRM_MSG_EXPIRE => add_sa_expire(&r),
        XFRM_MSG_POLEXPIRE => add_pol_expire(&r),
        XFRM_MSG_FLUSHSA => flush_sa(&r),
        XFRM_MSG_FLUSHPOLICY => flush_policy(&r),
        XFRM_MSG_NEWAE => new_ae(&r),
        XFRM_MSG_GETAE => get_ae(&r, out),
        XFRM_MSG_GETSADINFO => {
            out.push(sadinfo(&r.n, r.seq, r.portid));
            Ok(())
        }
        XFRM_MSG_GETSPDINFO => {
            out.push(spdinfo(&r.n, r.seq, r.portid));
            Ok(())
        }
        XFRM_MSG_NEWSPDINFO => set_spdinfo(&r),
        XFRM_MSG_SETDEFAULT => set_default(&r),
        XFRM_MSG_GETDEFAULT => {
            let spd = r.n.spd.lock();
            let p = [spd.default_in, spd.default_fwd, spd.default_out];
            drop(spd);
            out.push(Msg::new(XFRM_MSG_GETDEFAULT, 0, r.seq, r.portid, &p).finish());
            Ok(())
        }
        XFRM_MSG_MIGRATE => do_migrate(&r),
        XFRM_MSG_MIGRATE_STATE => do_migrate_state(&r),
        _ => Err(EINVAL),
    };
    res.map(|()| None)
}

// ── SAs ────────────────────────────────────────────────────────────────

/// `verify_one_alg` / `verify_auth_trunc` / `verify_aead`: the key must
/// fit in the attribute.
fn verify_alg(a: Option<&[u8]>, hdr: usize) -> Result<(), i32> {
    if let Some(d) = a {
        let bits = rd_u32(d, 64);
        if d.len() < hdr + key_bytes(bits) {
            return Err(EINVAL);
        }
    }
    Ok(())
}

/// `verify_newsa_info`.
fn verify_newsa(p: &UsersaInfo, a: &Attrs) -> Result<(), i32> {
    let sa_dir = a.u8(XFRMA_SA_DIR).unwrap_or(0);
    if p.family != AF_INET && p.family != AF_INET6 {
        return Err(EAFNOSUPPORT);
    }
    let mut family = p.sel.family;
    if family == 0 && p.flags & XFRM_STATE_AF_UNSPEC == 0 {
        family = p.family;
    }
    match family {
        0 => {}
        AF_INET if p.sel.prefixlen_d > 32 || p.sel.prefixlen_s > 32 => return Err(EINVAL),
        AF_INET6 if p.sel.prefixlen_d > 128 || p.sel.prefixlen_s > 128 => return Err(EINVAL),
        AF_INET | AF_INET6 => {}
        _ => return Err(EAFNOSUPPORT),
    }
    let auth = a.has(XFRMA_ALG_AUTH) || a.has(XFRMA_ALG_AUTH_TRUNC);
    let iptfs = [
        XFRMA_IPTFS_DROP_TIME,
        XFRMA_IPTFS_REORDER_WINDOW,
        XFRMA_IPTFS_DONT_FRAG,
        XFRMA_IPTFS_INIT_DELAY,
        XFRMA_IPTFS_MAX_QSIZE,
        XFRMA_IPTFS_PKT_SIZE,
    ]
    .iter()
    .any(|&t| a.has(t));
    match p.id.proto {
        IPPROTO_AH => {
            if !auth
                || a.has(XFRMA_ALG_AEAD)
                || a.has(XFRMA_ALG_CRYPT)
                || a.has(XFRMA_ALG_COMP)
                || a.has(XFRMA_TFCPAD)
            {
                return Err(EINVAL);
            }
        }
        IPPROTO_ESP => {
            if a.has(XFRMA_ALG_COMP)
                || (!auth && !a.has(XFRMA_ALG_CRYPT) && !a.has(XFRMA_ALG_AEAD))
                || ((auth || a.has(XFRMA_ALG_CRYPT)) && a.has(XFRMA_ALG_AEAD))
                || (a.has(XFRMA_TFCPAD) && p.mode != XFRM_MODE_TUNNEL)
                || (iptfs && p.mode != XFRM_MODE_IPTFS)
            {
                return Err(EINVAL);
            }
        }
        IPPROTO_COMP => {
            if !a.has(XFRMA_ALG_COMP)
                || a.has(XFRMA_ALG_AEAD)
                || auth
                || a.has(XFRMA_ALG_CRYPT)
                || a.has(XFRMA_TFCPAD)
                || p.id.spi >= 0x10000
            {
                return Err(EINVAL);
            }
        }
        IPPROTO_DSTOPTS | IPPROTO_ROUTING => {
            if a.has(XFRMA_ALG_COMP)
                || auth
                || a.has(XFRMA_ALG_AEAD)
                || a.has(XFRMA_ALG_CRYPT)
                || a.has(XFRMA_ENCAP)
                || a.has(XFRMA_SEC_CTX)
                || a.has(XFRMA_TFCPAD)
                || !a.has(XFRMA_COADDR)
            {
                return Err(EINVAL);
            }
        }
        _ => return Err(EPROTONOSUPPORT),
    }
    verify_alg(a.get(XFRMA_ALG_AEAD), ALGO_AEAD_LEN)?;
    verify_alg(a.get(XFRMA_ALG_AUTH_TRUNC), ALGO_AUTH_LEN)?;
    verify_alg(a.get(XFRMA_ALG_AUTH), ALGO_LEN)?;
    verify_alg(a.get(XFRMA_ALG_CRYPT), ALGO_LEN)?;
    verify_alg(a.get(XFRMA_ALG_COMP), ALGO_LEN)?;
    if let Some(c) = a.get(XFRMA_SEC_CTX) {
        // `verify_sec_ctx_len`.
        let ctx_len = usize::from(rd_u16(c, 6));
        if c.len() < 8 + ctx_len || rd_u16(c, 0) as usize != 8 + ctx_len {
            return Err(EINVAL);
        }
    }
    // `verify_replay`.
    match a.get(XFRMA_REPLAY_ESN_VAL) {
        None if p.flags & XFRM_STATE_ESN != 0 => return Err(EINVAL),
        None => {}
        Some(rt) => {
            let bmp_len = rd_u32(rt, 0);
            if bmp_len > (XFRMA_REPLAY_ESN_MAX / 32) {
                return Err(EINVAL);
            }
            let full = REPLAY_STATE_ESN_LEN + 4 * bmp_len as usize;
            if rt.len() < full && rt.len() != REPLAY_STATE_ESN_LEN {
                return Err(EINVAL);
            }
            if p.id.proto != IPPROTO_ESP && p.id.proto != IPPROTO_AH {
                return Err(EINVAL);
            }
            if p.replay_window != 0 {
                return Err(EINVAL);
            }
        }
    }
    match p.mode {
        XFRM_MODE_TRANSPORT | XFRM_MODE_TUNNEL | XFRM_MODE_ROUTEOPTIMIZATION | XFRM_MODE_BEET => {}
        XFRM_MODE_IPTFS if p.id.proto != IPPROTO_ESP || sa_dir == 0 => return Err(EINVAL),
        XFRM_MODE_IPTFS => {}
        _ => return Err(EINVAL),
    }
    if a.has(XFRMA_MTIMER_THRESH) && (!a.has(XFRMA_ENCAP) || sa_dir == XFRM_SA_DIR_OUT) {
        return Err(EINVAL);
    }
    if sa_dir == XFRM_SA_DIR_OUT {
        let replay_set = a
            .get(XFRMA_REPLAY_VAL)
            .is_some_and(|r| rd_u32(r, 4) != 0 || rd_u32(r, 8) != 0);
        if p.flags & (XFRM_STATE_DECAP_DSCP | XFRM_STATE_ICMP | XFRM_STATE_WILDRECV) != 0
            || p.replay_window != 0
            || a.has(XFRMA_IPTFS_DROP_TIME)
            || a.has(XFRMA_IPTFS_REORDER_WINDOW)
            || replay_set
        {
            return Err(EINVAL);
        }
    }
    if sa_dir == XFRM_SA_DIR_IN {
        let x = a.u32(XFRMA_SA_EXTRA_FLAGS).unwrap_or(0);
        if p.flags & XFRM_STATE_NOPMTUDISC != 0
            || x & (XFRM_SA_XFLAG_DONT_ENCAP_DSCP | XFRM_SA_XFLAG_OSEQ_MAY_WRAP) != 0
            || a.has(XFRMA_IPTFS_DONT_FRAG)
            || a.has(XFRMA_IPTFS_INIT_DELAY)
            || a.has(XFRMA_IPTFS_MAX_QSIZE)
            || a.has(XFRMA_IPTFS_PKT_SIZE)
        {
            return Err(EINVAL);
        }
    }
    Ok(())
}

/// `attach_one_algo` / `attach_auth` / `attach_auth_trunc` /
/// `attach_aead`: the canonical name, the key and the ICV length.
fn attach(kind: AlgKind, d: &[u8], hdr: usize) -> Result<AlgSpec, i32> {
    let name = alg_name(d);
    let bits = rd_u32(d, 64);
    let key = d[hdr..hdr + key_bytes(bits)].to_vec();
    let (desc, icv_bits) = match kind {
        AlgKind::Aead => {
            let icv = rd_u32(d, 68);
            (by_name(kind, &name, Some(icv)).ok_or(ENOSYS)?, icv)
        }
        AlgKind::Auth if hdr == ALGO_AUTH_LEN => {
            let desc = by_name(kind, &name, None).ok_or(ENOSYS)?;
            let trunc = rd_u32(d, 68);
            if trunc > desc.icv_full {
                return Err(EINVAL);
            }
            (desc, trunc)
        }
        AlgKind::Auth => {
            let desc = by_name(kind, &name, None).ok_or(ENOSYS)?;
            (desc, desc.icv_trunc)
        }
        // `xfrm_calg_get_byname(name, 1)`: a compression algorithm
        // needs a compressor (`crypto_has_acomp`).
        AlgKind::Comp => (
            by_name(kind, &name, None)
                .filter(|d| super::ipcomp::available(d.name))
                .ok_or(ENOSYS)?,
            0,
        ),
        _ => (by_name(kind, &name, None).ok_or(ENOSYS)?, 0),
    };
    Ok(AlgSpec {
        name: String::from(desc.name),
        key: Zeroizing::new(key),
        key_bits: bits,
        icv_bits,
    })
}

/// `xfrm_state_construct`.
fn construct(n: &NetXfrm, p: &UsersaInfo, a: &Attrs) -> Result<Arc<XfrmState>, i32> {
    let aead = a
        .get(XFRMA_ALG_AEAD)
        .map(|d| attach(AlgKind::Aead, d, ALGO_AEAD_LEN))
        .transpose()?;
    let auth = match a.get(XFRMA_ALG_AUTH_TRUNC) {
        Some(d) => Some(attach(AlgKind::Auth, d, ALGO_AUTH_LEN)?),
        None => a
            .get(XFRMA_ALG_AUTH)
            .map(|d| attach(AlgKind::Auth, d, ALGO_LEN))
            .transpose()?,
    };
    let crypt = a
        .get(XFRMA_ALG_CRYPT)
        .map(|d| attach(AlgKind::Crypt, d, ALGO_LEN))
        .transpose()?;
    let comp = a
        .get(XFRMA_ALG_COMP)
        .map(|d| attach(AlgKind::Comp, d, ALGO_LEN))
        .transpose()?;
    let (rseqth, etime) = {
        let sad = n.sad.lock();
        (sad.aevent_rseqth, sad.aevent_etime)
    };
    let pcpu_num = a.u32(XFRMA_SA_PCPU);
    if pcpu_num.is_some_and(|c| c as usize >= narf_lib::percpu::MAX_CPUS) {
        return Err(EINVAL);
    }
    let cfg = StateConfig {
        info: *p,
        aead,
        auth,
        crypt,
        comp,
        encap: a.get(XFRMA_ENCAP).map(EncapTmpl::parse),
        coaddr: a.get(XFRMA_COADDR).map(|d| rd_addr(d, 0)),
        tfcpad: a.u32(XFRMA_TFCPAD).unwrap_or(0),
        mark: a.mark(),
        smark: Mark {
            v: a.u32(XFRMA_SET_MARK).unwrap_or(0),
            m: a.u32(XFRMA_SET_MARK_MASK)
                .unwrap_or(if a.has(XFRMA_SET_MARK) { u32::MAX } else { 0 }),
        },
        if_id: a.u32(XFRMA_IF_ID).unwrap_or(0),
        extra_flags: a.u32(XFRMA_SA_EXTRA_FLAGS).unwrap_or(0),
        replay_esn: a.get(XFRMA_REPLAY_ESN_VAL).map(ReplayStateEsn::parse),
        replay_val: a.get(XFRMA_REPLAY_VAL).map(ReplayState::parse),
        ltime_val: a.get(XFRMA_LTIME_VAL).map(LifetimeCur::parse),
        replay_thresh: Some(a.u32(XFRMA_REPLAY_THRESH).unwrap_or(rseqth)),
        etimer_thresh: Some(a.u32(XFRMA_ETIMER_THRESH).unwrap_or(etime * 10)),
        dir: a.u8(XFRMA_SA_DIR).unwrap_or(0),
        nat_keepalive_interval: a.u32(XFRMA_NAT_KEEPALIVE_INTERVAL).unwrap_or(0),
        mapping_maxage: a.u32(XFRMA_MTIMER_THRESH).unwrap_or(0),
        pcpu_num,
        x6spi: None,
    };
    let x = XfrmState::build(n.net_ns_id, cfg)?;
    // "configure the hardware if offload is requested".
    if let Some(o) = a.get(XFRMA_OFFLOAD_DEV) {
        if let Err(e) = super::device::state_add(n, &x, &UserOffload::parse(o)) {
            x.kill();
            return Err(e);
        }
    }
    Ok(x)
}

/// `xfrm_add_sa` (NEWSA / UPDSA).
fn add_sa(r: &Req) -> Result<(), i32> {
    let p = UsersaInfo::parse(r.body);
    verify_newsa(&p, &r.attrs)?;
    let x = construct(&r.n, &p, &r.attrs)?;
    let added = if r.ty == XFRM_MSG_NEWSA {
        r.n.state_add(&x)
    } else {
        r.n.state_update(&x).map(|_| ())
    };
    if let Err(e) = added {
        x.kill();
        super::device::state_release(&x);
        return Err(e);
    }
    notify_sa(r.n.net_ns_id, &x, r.ty, r.req_pid, r.seq);
    Ok(())
}

/// `xfrm_user_state_lookup`.
fn user_state_lookup(n: &NetXfrm, id: &UsersaId, a: &Attrs) -> Result<Arc<XfrmState>, i32> {
    let mark = a.mark();
    if uses_spi(id.proto) {
        return n
            .state_lookup(&id.daddr, id.spi, id.proto, id.family, mark.v & mark.m)
            .ok_or(ESRCH);
    }
    let saddr = a.get(XFRMA_SRCADDR).map(|d| rd_addr(d, 0)).ok_or(EINVAL)?;
    n.state_find_byaddr(&id.daddr, &saddr, id.family, |x| {
        x.proto == id.proto && x.mark.matches(mark.v & mark.m)
    })
    .ok_or(ESRCH)
}

fn del_sa(r: &Req) -> Result<(), i32> {
    let id = UsersaId::parse(r.body);
    let x = user_state_lookup(&r.n, &id, &r.attrs)?;
    // A tunnel SA IPComp SAs use goes with the last of them.
    if x.kern() {
        return Err(EPERM);
    }
    if !r.n.state_delete(&x) {
        return Err(ESRCH);
    }
    notify_sa(r.n.net_ns_id, &x, XFRM_MSG_DELSA, r.req_pid, r.seq);
    Ok(())
}

fn get_sa(r: &Req, out: &mut Vec<Vec<u8>>) -> Result<(), i32> {
    let id = UsersaId::parse(r.body);
    let x = user_state_lookup(&r.n, &id, &r.attrs)?;
    out.push(state_msg(&x, XFRM_MSG_NEWSA, 0, r.seq, r.portid));
    Ok(())
}

/// The SA's attributes (`copy_to_user_state_extra`).
fn put_state_extra(m: &mut Msg, x: &XfrmState) {
    let d = x.dynm.lock();
    if x.extra_flags != 0 {
        m.u32(XFRMA_SA_EXTRA_FLAGS, x.extra_flags);
    }
    if let Some(c) = &d.coaddr {
        m.attr(XFRMA_COADDR, c);
    }
    if d.lastused != 0 {
        m.attr(XFRMA_LASTUSED, &d.lastused.to_ne_bytes());
    }
    if let Some(a) = &x.aead {
        let mut b = alloc::vec![0u8; ALGO_AEAD_LEN];
        put_alg_name(&mut b, &a.name);
        wr_u32(&mut b, 64, a.key_bits);
        wr_u32(&mut b, 68, a.icv_bits);
        b.extend_from_slice(&a.key);
        m.attr(XFRMA_ALG_AEAD, &b);
    }
    if let Some(a) = &x.auth {
        let mut b = alloc::vec![0u8; ALGO_LEN];
        put_alg_name(&mut b, &a.name);
        wr_u32(&mut b, 64, a.key_bits);
        b.extend_from_slice(&a.key);
        m.attr(XFRMA_ALG_AUTH, &b);
        let mut t = alloc::vec![0u8; ALGO_AUTH_LEN];
        put_alg_name(&mut t, &a.name);
        wr_u32(&mut t, 64, a.key_bits);
        wr_u32(&mut t, 68, a.icv_bits);
        t.extend_from_slice(&a.key);
        m.attr(XFRMA_ALG_AUTH_TRUNC, &t);
    }
    for (ty, alg) in [(XFRMA_ALG_CRYPT, &x.crypt), (XFRMA_ALG_COMP, &x.comp)] {
        if let Some(a) = alg {
            let mut b = alloc::vec![0u8; ALGO_LEN];
            put_alg_name(&mut b, &a.name);
            wr_u32(&mut b, 64, a.key_bits);
            b.extend_from_slice(&a.key);
            m.attr(ty, &b);
        }
    }
    if let Some(e) = &d.encap {
        let mut b = [0u8; ENCAP_TMPL_LEN];
        e.write(&mut b);
        m.attr(XFRMA_ENCAP, &b);
    }
    if x.tfcpad != 0 {
        m.u32(XFRMA_TFCPAD, x.tfcpad);
    }
    put_mark(m, &x.mark);
    if d.smark.v != 0 {
        m.u32(XFRMA_SET_MARK, d.smark.v);
        m.u32(XFRMA_SET_MARK_MASK, d.smark.m);
    }
    match d.replay.esn_state() {
        Some(e) => m.attr(XFRMA_REPLAY_ESN_VAL, &e.to_vec()),
        None => m.attr(XFRMA_REPLAY_VAL, &d.replay.legacy_state().to_vec()),
    };
    drop(d);
    if let Some(o) = x.offload() {
        m.attr(XFRMA_OFFLOAD_DEV, &o.to_user().to_bytes());
    }
    if x.if_id() != 0 {
        m.u32(XFRMA_IF_ID, x.if_id());
    }
    if x.mapping_maxage != 0 {
        m.u32(XFRMA_MTIMER_THRESH, x.mapping_maxage);
    }
    if x.pcpu_num != u32::MAX {
        m.u32(XFRMA_SA_PCPU, x.pcpu_num);
    }
    if x.dir() != 0 {
        m.attr(XFRMA_SA_DIR, &[x.dir()]);
    }
    if x.nat_keepalive_interval != 0 {
        m.u32(XFRMA_NAT_KEEPALIVE_INTERVAL, x.nat_keepalive_interval);
    }
}

fn put_mark(m: &mut Msg, mark: &Mark) {
    if mark.v != 0 || mark.m != 0 {
        let mut b = [0u8; MARK_LEN];
        wr_u32(&mut b, 0, mark.v);
        wr_u32(&mut b, 4, mark.m);
        m.attr(XFRMA_MARK, &b);
    }
}

/// `dump_one_state` / `xfrm_state_netlink`.
fn state_msg(x: &XfrmState, ty: u16, flags: u16, seq: u32, pid: u32) -> Vec<u8> {
    // `copy_to_user_state`: an offloaded SA's counters from its device.
    super::device::state_update_stats(x);
    let mut m = Msg::new(ty, flags, seq, pid, &x.usersa_info().to_vec());
    put_state_extra(&mut m, x);
    m.finish()
}

/// `xfrm_dump_sa` with its `XFRMA_PROTO` / `XFRMA_ADDRESS_FILTER`.
struct Sas {
    n: Arc<NetXfrm>,
    seq: u32,
    proto: u8,
    filter: Option<AddressFilter>,
    /// The number of the last one, as in [`NetXfrm::states_before`].
    last: u64,
}

/// `struct xfrm_address_filter`.
struct AddressFilter {
    saddr: XAddr,
    daddr: XAddr,
    family: u16,
    splen: u8,
    dplen: u8,
}

impl Sas {
    fn new(n: Arc<NetXfrm>, seq: u32, a: &Attrs) -> Self {
        Self {
            n,
            seq,
            proto: a.u8(XFRMA_PROTO).unwrap_or(0),
            filter: a.get(XFRMA_ADDRESS_FILTER).map(|f| AddressFilter {
                saddr: rd_addr(f, 0),
                daddr: rd_addr(f, 16),
                family: rd_u16(f, 32),
                splen: f[34],
                dplen: f[35],
            }),
            last: u64::MAX,
        }
    }

    fn wanted(&self, x: &XfrmState) -> bool {
        // `__xfrm_state_filter_match`.
        let fits = |f: &AddressFilter| {
            f.family == x.family
                && super::selector::prefix_match(&x.saddr, &f.saddr, f.splen, f.family)
                && super::selector::prefix_match(&x.daddr, &f.daddr, f.dplen, f.family)
        };
        proto_match(x.proto, self.proto) && self.filter.as_ref().is_none_or(fits)
    }
}

impl Walk for Sas {
    fn min_dump_alloc(&self) -> usize {
        // An SA with its algorithms and lifetimes.
        8192
    }

    fn pass(&mut self, skb: &mut Skb, _cb: &mut Callback, reader: &dyn Reader) -> Result<(), i32> {
        loop {
            let states = self.n.states_before(self.last);
            if states.is_empty() {
                return Ok(());
            }
            for (at, x) in states {
                if self.wanted(&x) {
                    skb.put(&state_msg(&x, XFRM_MSG_NEWSA, NLM_F_MULTI, self.seq, 0), 0)?;
                }
                self.last = at;
            }
            reader.cond_resched();
        }
    }
}

/// `xfrm_alloc_userspi`.
fn alloc_spi(r: &Req, out: &mut Vec<Vec<u8>>) -> Result<(), i32> {
    let p = UsersaInfo::parse(r.body);
    let min = rd_u32(r.body, USERSA_INFO_LEN);
    let max = rd_u32(r.body, USERSA_INFO_LEN + 4);
    // `verify_spi_info`.
    match p.id.proto {
        IPPROTO_AH | IPPROTO_ESP => {}
        IPPROTO_COMP if max < 0x10000 => {}
        _ => return Err(EINVAL),
    }
    if min > max {
        return Err(EINVAL);
    }
    let mark = r.attrs.mark();
    let if_id = r.attrs.u32(XFRMA_IF_ID).unwrap_or(0);
    if r.attrs
        .u32(XFRMA_SA_PCPU)
        .is_some_and(|c| c as usize >= narf_lib::percpu::MAX_CPUS)
    {
        return Err(EINVAL);
    }
    let family = p.family;
    let mut x = None;
    if p.seq != 0 {
        x =
            r.n.find_acq_byseq(mark.v & mark.m, p.seq)
                .filter(|x| super::selector::addr_equal(&x.daddr, &p.id.daddr, family));
    }
    let x = match x {
        Some(x) => x,
        None => {
            r.n.find_acq(
                &mark,
                p.mode,
                p.reqid,
                if_id,
                p.id.proto,
                &p.id.daddr,
                &p.saddr,
                true,
                family,
            )
            .ok_or(ENOENT)?
        }
    };
    r.n.alloc_spi(&x, min, max)?;
    if let Some(d) = r.attrs.u8(XFRMA_SA_DIR) {
        x.set_dir(d);
    }
    out.push(state_msg(&x, XFRM_MSG_NEWSA, 0, r.seq, r.portid));
    Ok(())
}

/// `xfrm_add_sa_expire`: a key manager asks for an expire.
fn add_sa_expire(r: &Req) -> Result<(), i32> {
    let st = UsersaInfo::parse(r.body);
    let hard = r.body[USERSA_INFO_LEN] != 0;
    let mark = r.attrs.mark();
    let x =
        r.n.state_lookup(
            &st.id.daddr,
            st.id.spi,
            st.id.proto,
            st.family,
            mark.v & mark.m,
        )
        .ok_or(ENOENT)?;
    if !x.is_valid() {
        return Err(EINVAL);
    }
    send_expire(r.n.net_ns_id, &x, hard, r.req_pid);
    if hard {
        r.n.state_delete(&x);
    }
    Ok(())
}

/// `xfrm_flush_sa`.
fn flush_sa(r: &Req) -> Result<(), i32> {
    let proto = r.body[0];
    if r.n.state_flush(proto) == 0 {
        return Ok(());
    }
    notify_flush_sa(r.n.net_ns_id, proto, r.seq, r.req_pid);
    Ok(())
}

/// `km_state_notify(NULL, FLUSHSA)`: netlink listeners, then PF_KEY
/// sockets.
pub(crate) fn notify_flush_sa(net_ns_id: u64, proto: u8, seq: u32, pid: u32) {
    let m = Msg::new(XFRM_MSG_FLUSHSA, 0, seq, pid, &[proto, 0, 0, 0]).finish();
    super::multicast(net_ns_id, XFRMNLGRP_SA, &m);
    crate::key::km_flush_sa(net_ns_id, proto, seq, pid);
}

/// The `xfrm_aevent_id` + attributes (`build_aevent`).
fn aevent_msg(x: &XfrmState, flags: u32, ty: u16, seq: u32, pid: u32) -> Vec<u8> {
    let mut id = [0u8; AEVENT_ID_LEN];
    UsersaId {
        daddr: x.daddr,
        spi: x.spi(),
        family: x.family,
        proto: x.proto,
    }
    .write(&mut id);
    id[24..40].copy_from_slice(&x.saddr);
    wr_u32(&mut id, 40, flags);
    wr_u32(&mut id, 44, x.reqid);
    let mut m = Msg::new(ty, 0, seq, pid, &id);
    let d = x.dynm.lock();
    match d.replay.esn_state() {
        Some(e) => m.attr(XFRMA_REPLAY_ESN_VAL, &e.to_vec()),
        None => m.attr(XFRMA_REPLAY_VAL, &d.replay.legacy_state().to_vec()),
    };
    let mut lt = [0u8; LIFETIME_CUR_LEN];
    d.curlft.write(&mut lt);
    m.attr(XFRMA_LTIME_VAL, &lt);
    if flags & XFRM_AE_RTHR != 0 {
        m.u32(XFRMA_REPLAY_THRESH, d.replay_maxdiff);
    }
    if flags & XFRM_AE_ETHR != 0 {
        m.u32(XFRMA_ETIMER_THRESH, d.replay_maxage);
    }
    drop(d);
    put_mark(&mut m, &x.mark);
    if x.if_id() != 0 {
        m.u32(XFRMA_IF_ID, x.if_id());
    }
    m.finish()
}

fn ae_lookup(r: &Req) -> Result<Arc<XfrmState>, i32> {
    let id = UsersaId::parse(r.body);
    let mark = r.attrs.mark();
    r.n.state_lookup(&id.daddr, id.spi, id.proto, id.family, mark.v & mark.m)
        .ok_or(ESRCH)
}

/// `xfrm_get_ae`.
fn get_ae(r: &Req, out: &mut Vec<Vec<u8>>) -> Result<(), i32> {
    let x = ae_lookup(r)?;
    let flags = rd_u32(r.body, 40);
    out.push(aevent_msg(&x, flags, XFRM_MSG_NEWAE, r.seq, r.portid));
    Ok(())
}

/// `xfrm_new_ae`: set the replay state, lifetimes and thresholds.
fn new_ae(r: &Req) -> Result<(), i32> {
    let a = &r.attrs;
    let (lt, rp, re, et, rt) = (
        a.get(XFRMA_LTIME_VAL),
        a.get(XFRMA_REPLAY_VAL),
        a.get(XFRMA_REPLAY_ESN_VAL),
        a.u32(XFRMA_ETIMER_THRESH),
        a.u32(XFRMA_REPLAY_THRESH),
    );
    if lt.is_none() && rp.is_none() && re.is_none() && et.is_none() && rt.is_none() {
        return Err(EINVAL);
    }
    if r.flags & NLM_F_REPLACE == 0 {
        return Err(EINVAL);
    }
    let x = ae_lookup(r)?;
    if !x.is_valid() {
        return Err(EINVAL);
    }
    {
        let mut d = x.dynm.lock();
        // `xfrm_replay_verify_len`.
        if let Some(re) = re {
            let Some(cur) = d.replay.esn_state() else {
                return Err(EINVAL);
            };
            let bmp_len = rd_u32(re, 0);
            if bmp_len != cur.bmp_len
                || re.len() < REPLAY_STATE_ESN_LEN + 4 * bmp_len as usize
                || rd_u32(re, 20) > bmp_len * 32
            {
                return Err(EINVAL);
            }
            d.replay.set_esn(&ReplayStateEsn::parse(re));
        } else if let Some(rp) = rp {
            d.replay.set_legacy(ReplayState::parse(rp));
        }
        if let Some(lt) = lt {
            let l = LifetimeCur::parse(lt);
            d.curlft.bytes = l.bytes;
            d.curlft.packets = l.packets;
            d.curlft.add_time = l.add_time;
            d.curlft.use_time = l.use_time;
        }
        if let Some(et) = et {
            d.replay_maxage = et;
        }
        if let Some(rt) = rt {
            d.replay_maxdiff = rt;
        }
    }
    let m = aevent_msg(&x, XFRM_AE_CU, XFRM_MSG_NEWAE, r.seq, r.req_pid);
    super::multicast(r.n.net_ns_id, XFRMNLGRP_AEVENTS, &m);
    Ok(())
}

/// An `XFRM_MSG_NEWAE` for the replay-state thresholds
/// (`xfrm_replay_notify`, `XFRM_AE_CR` / `XFRM_AE_CE`).
pub(crate) fn notify_aevent(net_ns_id: u64, x: &XfrmState, event: u32) {
    let m = aevent_msg(x, event, XFRM_MSG_NEWAE, 0, 0);
    super::multicast(net_ns_id, XFRMNLGRP_AEVENTS, &m);
}

fn sadinfo(n: &NetXfrm, seq: u32, portid: u32) -> Vec<u8> {
    let (cnt, buckets) = {
        let sad = n.sad.lock();
        (sad.count() as u32, sad.buckets() as u32)
    };
    let mut m = Msg::new(XFRM_MSG_NEWSADINFO, 0, seq, portid, &0u32.to_ne_bytes());
    m.u32(XFRMA_SAD_CNT, cnt);
    let mut h = [0u8; 8];
    wr_u32(&mut h, 0, buckets);
    wr_u32(&mut h, 4, super::hash::MAX_BUCKETS as u32);
    m.attr(XFRMA_SAD_HINFO, &h);
    m.finish()
}

fn spdinfo(n: &NetXfrm, seq: u32, portid: u32) -> Vec<u8> {
    let (cnt, buckets, [h4, h6]) = {
        let spd = n.spd.lock();
        let pols = &spd.pols;
        (pols.count(), pols.buckets(), pols.thresholds())
    };
    let scnt = super::sock::policy_counts(n.net_ns_id);
    let mut info = [0u8; SPDINFO_LEN];
    for i in 0..3 {
        wr_u32(&mut info, 4 * i, cnt[i] as u32);
        wr_u32(&mut info, 12 + 4 * i, scnt[i]);
    }
    let mut m = Msg::new(XFRM_MSG_NEWSPDINFO, 0, seq, portid, &0u32.to_ne_bytes());
    m.attr(XFRMA_SPD_INFO, &info);
    let mut h = [0u8; 8];
    wr_u32(&mut h, 0, buckets as u32);
    wr_u32(&mut h, 4, super::hash::MAX_BUCKETS as u32);
    m.attr(XFRMA_SPD_HINFO, &h);
    m.attr(XFRMA_SPD_IPV4_HTHRESH, &[h4.0, h4.1]);
    m.attr(XFRMA_SPD_IPV6_HTHRESH, &[h6.0, h6.1]);
    m.finish()
}

/// `xfrm_set_spdinfo`: the hash thresholds (`XFRMA_SPD_*_HTHRESH`).
fn set_spdinfo(r: &Req) -> Result<(), i32> {
    // These attributes use `xfrma_spd_policy`, whose numbering differs
    // from `xfrma_policy`: re-parse loosely.
    let mut b = &r.body[4..];
    let mut h4 = None;
    let mut h6 = None;
    while b.len() >= 4 {
        let len = usize::from(rd_u16(b, 0));
        if len < 4 || len > b.len() {
            break;
        }
        let ty = rd_u16(b, 2) & NLA_TYPE_MASK;
        let d = &b[4..len];
        if ty == XFRMA_SPD_IPV4_HTHRESH || ty == XFRMA_SPD_IPV6_HTHRESH {
            if d.len() < 2 {
                return Err(ERANGE);
            }
            let (max, slot) = if ty == XFRMA_SPD_IPV4_HTHRESH {
                (32, &mut h4)
            } else {
                (128, &mut h6)
            };
            if d[0] > max || d[1] > max {
                return Err(EINVAL);
            }
            *slot = Some((d[0], d[1]));
        }
        b = &b[align4(len).min(b.len())..];
    }
    let mut spd = r.n.spd.lock();
    let [now4, now6] = spd.pols.thresholds();
    spd.pols
        .set_thresholds([h4.unwrap_or(now4), h6.unwrap_or(now6)]);
    Ok(())
}

/// `xfrm_set_default`.
fn set_default(r: &Req) -> Result<(), i32> {
    let valid = |v: u8| v == XFRM_USERPOLICY_BLOCK || v == XFRM_USERPOLICY_ACCEPT;
    let (i, f, o) = (r.body[0], r.body[1], r.body[2]);
    let p = {
        let mut spd = r.n.spd.lock();
        let before = spd.blocked_by_default();
        if valid(i) {
            spd.default_in = i;
        }
        if valid(f) {
            spd.default_fwd = f;
        }
        if valid(o) {
            spd.default_out = o;
        }
        super::active_add(spd.blocked_by_default());
        super::active_sub(before);
        [spd.default_in, spd.default_fwd, spd.default_out]
    };
    let m = Msg::new(XFRM_MSG_GETDEFAULT, 0, 0, 0, &p).finish();
    super::multicast(r.n.net_ns_id, XFRMNLGRP_POLICY, &m);
    Ok(())
}

// ── policies ───────────────────────────────────────────────────────────

/// `copy_from_user_policy_type` + `verify_policy_type`
/// (`CONFIG_XFRM_SUB_POLICY`: main and sub).
fn policy_type(a: &Attrs) -> Result<u8, i32> {
    match a
        .get(XFRMA_POLICY_TYPE)
        .map_or(XFRM_POLICY_TYPE_MAIN, |d| d[0])
    {
        t @ (XFRM_POLICY_TYPE_MAIN | XFRM_POLICY_TYPE_SUB) => Ok(t),
        _ => Err(EINVAL),
    }
}

/// `copy_to_user_policy_type`: `struct xfrm_userpolicy_type`, its two
/// holes zeroed.
fn put_policy_type(m: &mut Msg, ptype: u8) {
    let mut b = [0u8; USERPOLICY_TYPE_LEN];
    b[0] = ptype;
    m.attr(XFRMA_POLICY_TYPE, &b);
}

/// The templates of `XFRMA_TMPL`.
pub(crate) fn parse_tmpls(d: Option<&[u8]>) -> Vec<UserTmpl> {
    d.map_or_else(Vec::new, |d| {
        d.chunks_exact(USER_TMPL_LEN).map(UserTmpl::parse).collect()
    })
}

/// `xfrm_add_policy`.
fn add_policy(r: &Req) -> Result<(), i32> {
    let p = UserpolicyInfo::parse(r.body);
    verify_policy_info(&p)?;
    let ptype = policy_type(&r.attrs)?;
    let mut tmpls = parse_tmpls(r.attrs.get(XFRMA_TMPL));
    validate_tmpls(&mut tmpls, p.sel.family, p.dir)?;
    let pol = XfrmPolicy::new(
        &p,
        &tmpls,
        ptype,
        r.attrs.mark(),
        r.attrs.u32(XFRMA_IF_ID).unwrap_or(0),
    );
    if let Some(o) = r.attrs.get(XFRMA_OFFLOAD_DEV) {
        super::device::policy_add(&r.n, &pol, &UserOffload::parse(o), p.dir)?;
    }
    if let Err(e) = r.n.policy_insert(p.dir, &pol, r.ty == XFRM_MSG_NEWPOLICY) {
        super::device::policy_release(&pol);
        return Err(e);
    }
    notify_policy(r.n.net_ns_id, &pol, p.dir, r.ty, false, r.req_pid, r.seq);
    Ok(())
}

/// `xfrm_get_policy` (GETPOLICY / DELPOLICY).
fn get_policy(r: &Req, out: &mut Vec<Vec<u8>>) -> Result<(), i32> {
    let id = UserpolicyId::parse(r.body);
    let delete = r.ty == XFRM_MSG_DELPOLICY;
    let ptype = policy_type(&r.attrs)?;
    if id.dir >= XFRM_POLICY_MAX {
        return Err(EINVAL);
    }
    let if_id = r.attrs.u32(XFRMA_IF_ID).unwrap_or(0);
    let mark = r.attrs.mark();
    let pol = if id.index != 0 {
        r.n.policy_byid(&mark, if_id, ptype, id.dir, id.index, delete)
    } else {
        r.n.policy_bysel(&mark, if_id, ptype, id.dir, &id.sel, delete)
    }?;
    if delete {
        notify_policy(
            r.n.net_ns_id,
            &pol,
            id.dir,
            XFRM_MSG_DELPOLICY,
            id.index != 0,
            r.req_pid,
            r.seq,
        );
    } else {
        out.push(policy_msg(
            &pol,
            id.dir,
            XFRM_MSG_NEWPOLICY,
            0,
            r.seq,
            r.portid,
        ));
    }
    Ok(())
}

/// `xfrm_add_pol_expire`.
fn add_pol_expire(r: &Req) -> Result<(), i32> {
    let p = UserpolicyInfo::parse(r.body);
    let hard = r.body[USERPOLICY_INFO_LEN] != 0;
    let ptype = policy_type(&r.attrs)?;
    if p.dir >= XFRM_POLICY_MAX {
        return Err(EINVAL);
    }
    let if_id = r.attrs.u32(XFRMA_IF_ID).unwrap_or(0);
    let mark = r.attrs.mark();
    let pol = if p.index != 0 {
        r.n.policy_byid(&mark, if_id, ptype, p.dir, p.index, false)
    } else {
        r.n.policy_bysel(&mark, if_id, ptype, p.dir, &p.sel, false)
    }?;
    if pol.is_dead() {
        return Err(ENOENT);
    }
    if hard {
        r.n.policy_delete(p.dir, &pol);
    }
    send_polexpire(r.n.net_ns_id, &pol, p.dir, hard, r.req_pid);
    Ok(())
}

/// `xfrm_flush_policy`.
fn flush_policy(r: &Req) -> Result<(), i32> {
    let ptype = policy_type(&r.attrs)?;
    if r.n.policy_flush(ptype) == 0 {
        return Ok(());
    }
    notify_flush_policy(r.n.net_ns_id, ptype, r.seq, r.req_pid);
    Ok(())
}

/// `km_policy_notify(NULL, FLUSHPOLICY)`: netlink listeners, then PF_KEY
/// sockets.
pub(crate) fn notify_flush_policy(net_ns_id: u64, ptype: u8, seq: u32, pid: u32) {
    let mut m = Msg::new(XFRM_MSG_FLUSHPOLICY, 0, seq, pid, &[]);
    put_policy_type(&mut m, ptype);
    super::multicast(net_ns_id, XFRMNLGRP_POLICY, &m.finish());
    crate::key::km_flush_policy(net_ns_id, ptype, seq, pid);
}

/// A policy's attributes after its header (`copy_to_user_tmpl`, policy
/// type, mark, `if_id`).
fn put_policy_extra(m: &mut Msg, pol: &XfrmPolicy) {
    if !pol.tmpls.is_empty() {
        let mut b = alloc::vec![0u8; USER_TMPL_LEN * pol.tmpls.len()];
        for (i, t) in pol.tmpls.iter().enumerate() {
            t.to_user().write(&mut b[i * USER_TMPL_LEN..]);
        }
        m.attr(XFRMA_TMPL, &b);
    }
    put_policy_type(m, pol.ptype);
    put_mark(m, &pol.mark);
    if pol.if_id != 0 {
        m.u32(XFRMA_IF_ID, pol.if_id);
    }
    if let Some(o) = pol.offload() {
        m.attr(XFRMA_OFFLOAD_DEV, &o.to_user().to_bytes());
    }
}

fn policy_info_bytes(pol: &XfrmPolicy, dir: u8) -> Vec<u8> {
    let mut b = alloc::vec![0u8; USERPOLICY_INFO_LEN];
    pol.user_info(dir).write(&mut b);
    b
}

/// `dump_one_policy` / `xfrm_policy_netlink`.
pub(crate) fn policy_msg(
    pol: &XfrmPolicy,
    dir: u8,
    ty: u16,
    flags: u16,
    seq: u32,
    pid: u32,
) -> Vec<u8> {
    let mut m = Msg::new(ty, flags, seq, pid, &policy_info_bytes(pol, dir));
    put_policy_extra(&mut m, pol);
    m.finish()
}

/// `xfrm_dump_policy`: newest first (`policy_all` is head-inserted),
/// socket policies included with their `XFRM_POLICY_MAX + dir`.
struct Policies {
    n: Arc<NetXfrm>,
    seq: u32,
    place: PolicyPlace,
}

/// Behind which policy a dump goes on: one of the namespace, by its number
/// ([`NetXfrm::policies_before`]), or one of a socket.
#[derive(Clone, Copy)]
enum PolicyPlace {
    Table(u64),
    Sockets(Option<super::sock::PolicyPlace>),
}

impl Policies {
    /// The next few policies, each with its place and its direction in a message.
    fn next(&self) -> Vec<(PolicyPlace, u8, Arc<XfrmPolicy>)> {
        let mut last = None;
        match self.place {
            PolicyPlace::Table(than) => {
                let policies = self.n.policies_before(than);
                if !policies.is_empty() {
                    let of = |(at, dir, p)| (PolicyPlace::Table(at), dir, p);
                    return policies.into_iter().map(of).collect();
                }
            }
            PolicyPlace::Sockets(at) => last = at,
        }
        let policies = super::sock::socket_policies_behind(self.n.net_ns_id, last);
        let of = |(at, dir, p)| (PolicyPlace::Sockets(Some(at)), XFRM_POLICY_MAX + dir, p);
        policies.into_iter().map(of).collect()
    }
}

impl Walk for Policies {
    fn min_dump_alloc(&self) -> usize {
        // A policy with its templates.
        8192
    }

    fn pass(&mut self, skb: &mut Skb, _cb: &mut Callback, reader: &dyn Reader) -> Result<(), i32> {
        loop {
            let policies = self.next();
            if policies.is_empty() {
                return Ok(());
            }
            for (at, dir, p) in policies {
                let message = policy_msg(&p, dir, XFRM_MSG_NEWPOLICY, NLM_F_MULTI, self.seq, 0);
                skb.put(&message, 0)?;
                self.place = at;
            }
            reader.cond_resched();
        }
    }
}

// ── kernel events ──────────────────────────────────────────────────────

/// `km_state_notify`: NEWSA / UPDSA / DELSA to `XFRMNLGRP_SA`
/// (`xfrm_notify_sa`), then to PF_KEY sockets.
pub(crate) fn notify_sa(net_ns_id: u64, x: &XfrmState, event: u16, pid: u32, seq: u32) {
    let m = if event == XFRM_MSG_DELSA {
        let mut id = [0u8; USERSA_ID_LEN];
        UsersaId {
            daddr: x.daddr,
            spi: x.spi(),
            family: x.family,
            proto: x.proto,
        }
        .write(&mut id);
        let mut m = Msg::new(event, 0, seq, pid, &id);
        m.attr(XFRMA_SA, &x.usersa_info().to_vec());
        put_state_extra(&mut m, x);
        m.finish()
    } else {
        state_msg(x, event, 0, seq, pid)
    };
    super::multicast(net_ns_id, XFRMNLGRP_SA, &m);
    crate::key::km_notify_sa(net_ns_id, x, event, seq, pid);
}

/// `km_policy_notify`: `xfrm_notify_policy`, then PF_KEY sockets.
pub(crate) fn notify_policy(
    net_ns_id: u64,
    pol: &XfrmPolicy,
    dir: u8,
    event: u16,
    byid: bool,
    pid: u32,
    seq: u32,
) {
    let m = if event == XFRM_MSG_DELPOLICY {
        let id = UserpolicyId {
            sel: if byid { Selector::default() } else { pol.sel },
            index: if byid { pol.index() } else { 0 },
            dir,
        };
        let mut b = alloc::vec![0u8; USERPOLICY_ID_LEN];
        id.write(&mut b);
        let mut m = Msg::new(event, 0, seq, pid, &b);
        m.attr(XFRMA_POLICY, &policy_info_bytes(pol, dir));
        put_policy_extra(&mut m, pol);
        m.finish()
    } else {
        policy_msg(pol, dir, event, 0, seq, pid)
    };
    super::multicast(net_ns_id, XFRMNLGRP_POLICY, &m);
    crate::key::km_notify_policy(net_ns_id, pol, dir, event, byid, seq, pid);
}

/// `xfrm_exp_state_notify` (`build_expire`) to `XFRMNLGRP_EXPIRE`.
fn send_expire(net_ns_id: u64, x: &XfrmState, hard: bool, pid: u32) {
    let mut b = x.usersa_info().to_vec();
    b.resize(USER_EXPIRE_LEN, 0);
    b[USERSA_INFO_LEN] = u8::from(hard);
    let mut m = Msg::new(XFRM_MSG_EXPIRE, 0, 0, pid, &b);
    put_mark(&mut m, &x.mark);
    if x.if_id() != 0 {
        m.u32(XFRMA_IF_ID, x.if_id());
    }
    if x.dir() != 0 {
        m.attr(XFRMA_SA_DIR, &[x.dir()]);
    }
    super::multicast(net_ns_id, XFRMNLGRP_EXPIRE, &m.finish());
    crate::key::km_expire(net_ns_id, x, hard);
}

/// `km_state_expired` from the lifetime checks.
pub(crate) fn notify_expire(net_ns_id: u64, x: &XfrmState, hard: bool) {
    send_expire(net_ns_id, x, hard, 0);
}

/// `xfrm_send_policy_notify` for an expiry (`build_polexpire`).
fn send_polexpire(net_ns_id: u64, pol: &XfrmPolicy, dir: u8, hard: bool, pid: u32) {
    let mut b = policy_info_bytes(pol, dir);
    b.resize(USER_POLEXPIRE_LEN, 0);
    b[USERPOLICY_INFO_LEN] = u8::from(hard);
    let mut m = Msg::new(XFRM_MSG_POLEXPIRE, 0, 0, pid, &b);
    put_policy_extra(&mut m, pol);
    super::multicast(net_ns_id, XFRMNLGRP_EXPIRE, &m.finish());
}

/// `km_policy_expired` from the policy timer.
pub(crate) fn notify_polexpire(net_ns_id: u64, pol: &XfrmPolicy, dir: u8, hard: bool) {
    send_polexpire(net_ns_id, pol, dir, hard, 0);
}

/// `km_query`: `xfrm_send_acquire` (`build_acquire`) to
/// `XFRMNLGRP_ACQUIRE`, then `SADB_ACQUIRE` to registered PF_KEY sockets:
/// whether a listener of either got it.
pub(crate) fn send_acquire(net_ns_id: u64, x: &XfrmState, t: &XfrmTmpl, pol: &XfrmPolicy) -> bool {
    let mut b = alloc::vec![0u8; USER_ACQUIRE_LEN];
    XfrmId {
        daddr: x.daddr,
        spi: x.spi(),
        proto: x.proto,
    }
    .write(&mut b[0..]);
    b[24..40].copy_from_slice(&x.saddr);
    x.dynm.lock().sel.write(&mut b[40..]);
    pol.user_info(XFRM_POLICY_OUT).write(&mut b[96..]);
    wr_u32(&mut b, 264, t.aalgos);
    wr_u32(&mut b, 268, t.ealgos);
    wr_u32(&mut b, 272, t.calgos);
    wr_u32(&mut b, 276, x.km_seq);
    let mut m = Msg::new(XFRM_MSG_ACQUIRE, 0, 0, 0, &b);
    put_policy_extra(&mut m, pol);
    if x.pcpu_num != u32::MAX {
        m.u32(XFRMA_SA_PCPU, x.pcpu_num);
    }
    let nl = super::multicast(net_ns_id, XFRMNLGRP_ACQUIRE, &m.finish());
    let pf = crate::key::km_acquire(net_ns_id, x, t, pol);
    nl || pf
}

/// `xfrm_add_acquire`: a key manager injects an ACQUIRE for each of the
/// policy's templates.
fn add_acquire(r: &Req) -> Result<(), i32> {
    let b = r.body;
    let saddr = rd_addr(b, 24);
    let sel = Selector::parse(&b[40..]);
    let up = UserpolicyInfo::parse(&b[96..]);
    verify_policy_info(&up)?;
    let mut tmpls = parse_tmpls(r.attrs.get(XFRMA_TMPL));
    validate_tmpls(&mut tmpls, up.sel.family, up.dir)?;
    let mark = r.attrs.mark();
    let ptype = policy_type(&r.attrs)?;
    let pol = XfrmPolicy::new(
        &up,
        &tmpls,
        ptype,
        mark,
        r.attrs.u32(XFRMA_IF_ID).unwrap_or(0),
    );
    for (i, t) in pol.tmpls.iter().enumerate() {
        let mut t = *t;
        t.aalgos = rd_u32(b, 264);
        t.ealgos = rd_u32(b, 268);
        t.calgos = rd_u32(b, 272);
        let x = XfrmState::larval(
            r.n.net_ns_id,
            sel,
            t.id,
            saddr,
            tmpls[i].family,
            t.mode,
            t.reqid,
            mark,
            pol.if_id,
            next_acqseq(),
            0,
            0,
        );
        send_acquire(r.n.net_ns_id, &x, &t, &pol);
    }
    Ok(())
}

// ── migration ──────────────────────────────────────────────────────────

/// `XFRMA_OFFLOAD_DEV`.
fn user_offload(a: &Attrs) -> Option<UserOffload> {
    a.get(XFRMA_OFFLOAD_DEV).map(UserOffload::parse)
}

/// `xfrm_do_migrate` + `copy_from_user_migrate`.
fn do_migrate(r: &Req) -> Result<(), i32> {
    let pi = UserpolicyId::parse(r.body);
    let rt = r.attrs.get(XFRMA_MIGRATE).ok_or(EINVAL)?;
    let k = r.attrs.get(XFRMA_KMADDRESS).map(UserKmaddress::parse);
    let ptype = policy_type(&r.attrs)?;
    let num = rt.len() / USER_MIGRATE_LEN;
    if num == 0 || num > XFRM_MAX_DEPTH {
        return Err(EINVAL);
    }
    let m: Vec<UserMigrate> = rt
        .chunks_exact(USER_MIGRATE_LEN)
        .map(UserMigrate::parse)
        .collect();
    super::migrate::migrate(
        &r.n,
        &pi.sel,
        pi.dir,
        ptype,
        &m,
        k.as_ref(),
        r.attrs.get(XFRMA_ENCAP).map(EncapTmpl::parse),
        r.attrs.u32(XFRMA_IF_ID).unwrap_or(0),
        user_offload(&r.attrs),
    )
}

/// `km_migrate`: `xfrm_send_migrate` (`build_migrate`) to
/// `XFRMNLGRP_MIGRATE` (the request's selector and direction, the key
/// managers' addresses, the encapsulation, the policy type and one
/// `XFRMA_MIGRATE` per entry), then `SADB_X_MIGRATE` to PF_KEY sockets.
pub(crate) fn send_migrate(
    net_ns_id: u64,
    sel: &Selector,
    dir: u8,
    ptype: u8,
    m: &[UserMigrate],
    k: Option<&UserKmaddress>,
    encap: Option<&EncapTmpl>,
) {
    let mut b = alloc::vec![0u8; USERPOLICY_ID_LEN];
    UserpolicyId {
        sel: *sel,
        index: 0,
        dir,
    }
    .write(&mut b);
    let mut msg = Msg::new(XFRM_MSG_MIGRATE, 0, 0, 0, &b);
    if let Some(k) = k {
        let mut b = [0u8; USER_KMADDRESS_LEN];
        k.write(&mut b);
        msg.attr(XFRMA_KMADDRESS, &b);
    }
    if let Some(e) = encap {
        let mut b = [0u8; ENCAP_TMPL_LEN];
        e.write(&mut b);
        msg.attr(XFRMA_ENCAP, &b);
    }
    put_policy_type(&mut msg, ptype);
    for mp in m {
        let mut b = [0u8; USER_MIGRATE_LEN];
        mp.write(&mut b);
        msg.attr(XFRMA_MIGRATE, &b);
    }
    super::multicast(net_ns_id, XFRMNLGRP_MIGRATE, &msg.finish());
    crate::key::km_migrate(net_ns_id, sel, dir, ptype, m, k);
}

/// `xfrm_do_migrate_state`.
fn do_migrate_state(r: &Req) -> Result<(), i32> {
    let um = UserMigrateState::parse(r.body);
    if um.id.spi == 0
        || um.reserved != 0
        || um.flags & !XFRM_MIGRATE_STATE_KNOWN_FLAGS != 0
        || !matches!(um.new_family, AF_INET | AF_INET6)
    {
        return Err(EINVAL);
    }
    if um.flags & XFRM_MIGRATE_STATE_UPDATE_H2H_SEL == 0 {
        // `verify_selector_prefixlen`.
        let s = &um.new_sel;
        match s.family {
            0 => {}
            AF_INET if s.prefixlen_d <= 32 && s.prefixlen_s <= 32 => {}
            AF_INET6 if s.prefixlen_d <= 128 && s.prefixlen_s <= 128 => {}
            _ => return Err(EINVAL),
        }
    }
    let raw_mark = |d: &[u8]| Mark {
        v: rd_u32(d, 0),
        m: rd_u32(d, 4),
    };
    let req = super::migrate::StateMove {
        um,
        encap: r.attrs.get(XFRMA_ENCAP).map(EncapTmpl::parse),
        mtimer_thresh: r.attrs.u32(XFRMA_MTIMER_THRESH),
        nat_keepalive_interval: r.attrs.u32(XFRMA_NAT_KEEPALIVE_INTERVAL),
        new_mark: r.attrs.get(XFRMA_MARK).map(raw_mark),
        smark: r.attrs.u32(XFRMA_SET_MARK).map(|v| Mark {
            v,
            m: r.attrs.u32(XFRMA_SET_MARK_MASK).unwrap_or(u32::MAX),
        }),
        xuo: user_offload(&r.attrs),
    };
    let moved = super::migrate::migrate_state(&r.n, &req)?;
    // `xfrm_send_migrate_state` (`build_migrate_state`).
    let xc = &moved.xc;
    let mut hdr = um;
    let (sel, smark) = {
        let d = xc.dynm.lock();
        (d.sel, d.smark)
    };
    hdr.new_sel = sel;
    let mut b = [0u8; USER_MIGRATE_STATE_LEN];
    hdr.write(&mut b);
    let mut m = Msg::new(XFRM_MSG_MIGRATE_STATE, 0, r.seq, r.req_pid, &b);
    if let Some(e) = moved.encap {
        let mut b = [0u8; ENCAP_TMPL_LEN];
        e.write(&mut b);
        m.attr(XFRMA_ENCAP, &b);
    }
    if let Some(o) = moved.xuo {
        m.attr(XFRMA_OFFLOAD_DEV, &o.to_bytes());
    }
    if let Some(d) = r.attrs.get(XFRMA_MARK) {
        m.attr(XFRMA_MARK, &d[..MARK_LEN]);
    }
    if smark.v | smark.m != 0 {
        m.u32(XFRMA_SET_MARK, smark.v);
        m.u32(XFRMA_SET_MARK_MASK, smark.m);
    }
    if xc.mapping_maxage != 0 {
        m.u32(XFRMA_MTIMER_THRESH, xc.mapping_maxage);
    }
    if xc.nat_keepalive_interval != 0 {
        m.u32(XFRMA_NAT_KEEPALIVE_INTERVAL, xc.nat_keepalive_interval);
    }
    if xc.dir() != 0 {
        m.attr(XFRMA_SA_DIR, &[xc.dir()]);
    }
    super::multicast(r.n.net_ns_id, XFRMNLGRP_MIGRATE, &m.finish());
    Ok(())
}

/// `km_new_mapping`: a NAT-T peer's address or port changed
/// (`xfrm_send_mapping`; PF_KEY's `SADB_X_NAT_T_NEW_MAPPING` only when no
/// netlink listener took it, as the first key manager to succeed ends
/// the walk).
pub(crate) fn notify_mapping(net_ns_id: u64, x: &XfrmState, new_addr: &XAddr, new_sport: u16) {
    let mut b = [0u8; USER_MAPPING_LEN];
    UsersaId {
        daddr: x.daddr,
        spi: x.spi(),
        family: x.family,
        proto: x.proto,
    }
    .write(&mut b);
    wr_u32(&mut b, 24, x.reqid);
    let encap = x.dynm.lock().encap.unwrap_or_default();
    b[28..44].copy_from_slice(&x.saddr);
    b[44..60].copy_from_slice(new_addr);
    wr_be16(&mut b, 60, encap.sport);
    wr_be16(&mut b, 62, new_sport);
    let m = Msg::new(XFRM_MSG_MAPPING, 0, 0, 0, &b).finish();
    if !super::multicast(net_ns_id, XFRMNLGRP_MAPPING, &m) {
        crate::key::km_new_mapping(net_ns_id, x, new_addr, new_sport);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ack_shapes() {
        let req = Msg::new(XFRM_MSG_FLUSHSA, NLM_F_ACK | 1, 7, 0, &[50]).finish();
        let a = ack(0, &req, 99);
        assert_eq!(rd_u32(&a, 0) as usize, a.len());
        assert_eq!(rd_u16(&a, 4), NLMSG_ERROR);
        assert_eq!(rd_u16(&a, 6), NLM_F_CAPPED);
        assert_eq!(rd_u32(&a, 8), 7);
        assert_eq!(rd_u32(&a, 12), 99);
        assert_eq!(a.len(), 16 + 4 + 16);
        let e = ack(EINVAL, &req, 99);
        assert_eq!(rd_u32(&e, 16) as i32, -EINVAL);
        assert_eq!(e.len(), 16 + 4 + req.len());
    }

    #[test]
    fn attr_validation() {
        let mut m = Msg::new(0, 0, 0, 0, &[]);
        m.attr(XFRMA_MARK, &[1, 2, 3]);
        let v = m.finish();
        assert_eq!(Attrs::parse(&v[16..]).err(), Some(ERANGE));
        let mut m = Msg::new(0, 0, 0, 0, &[]);
        m.attr(XFRMA_SA_DIR, &[3]);
        let v = m.finish();
        assert_eq!(Attrs::parse(&v[16..]).err(), Some(ERANGE));
        let mut m = Msg::new(0, 0, 0, 0, &[]);
        m.u32(XFRMA_IF_ID, 5).u32(XFRMA_IF_ID, 6).attr(200, &[]);
        let v = m.finish();
        assert_eq!(Attrs::parse(&v[16..]).unwrap().u32(XFRMA_IF_ID), Some(6));
    }
}
