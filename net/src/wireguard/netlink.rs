// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2015-2019 Jason A. Donenfeld <Jason@zx2c4.com>. All Rights Reserved.
// SPDX-FileCopyrightText: NARF contributors
// Linux sources for portions of this file:
// - drivers/net/wireguard/netlink.c (GPL-2.0)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.3-rc4/drivers/net/wireguard/netlink.c
//   Original authors: Jason A. Donenfeld
// - drivers/net/wireguard/generated/netlink.c ((GPL-2.0 WITH Linux-syscall-note) OR BSD-3-Clause)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.3-rc4/drivers/net/wireguard/generated/netlink.c
//   Generated from Documentation/netlink/specs/wireguard.yaml (WireGuard by Jason A. Donenfeld)
// - include/uapi/linux/wireguard.h ((GPL-2.0 WITH Linux-syscall-note) OR BSD-3-Clause)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.3-rc4/include/uapi/linux/wireguard.h
//   Generated from Documentation/netlink/specs/wireguard.yaml (WireGuard by Jason A. Donenfeld)
// Modified for NARF. Attribution updated 2026-12-15.
// Linux kernel credits: see LICENSES.md.

//! The `wireguard` generic-netlink family (what `wg show` / `wg setconf`
//! speak): `WG_CMD_GET_DEVICE` (a dump, split over as many messages as
//! the peers and allowed IPs need) and `WG_CMD_SET_DEVICE`, both
//! `GENL_UNS_ADMIN_PERM`.
//!
//! Attribute policies are Linux's: keys are exactly 32 bytes, the flag
//! attributes are masks of the defined flags, an endpoint is a
//! `sockaddr_in` / `sockaddr_in6`, nested arrays carry one nest per peer
//! and per allowed IP. A request names its device by exactly one of
//! `WGDEVICE_A_IFINDEX` / `WGDEVICE_A_IFNAME` (-EBADR otherwise), in the
//! requester's namespace; a device of another kind is -EOPNOTSUPP.
//!
//! The family id is fixed at [`WG_GENL_ID`]; userspace resolves it by
//! name (`CTRL_CMD_GETFAMILY "wireguard"`).

extern crate alloc;

use alloc::sync::Arc;
use alloc::vec::Vec;

use zeroize::Zeroize;

use super::addr::{Endpoint, AF_INET, AF_INET6};
use super::allowedips::AllowedIp;
use super::device::{
    self, by_uid, DeviceSnapshot, PeerSnapshot, WgDevice, EBADR, EINVAL, ENODEV, EOPNOTSUPP, EPERM,
    EPFNOSUPPORT,
};
use crate::iface::DevUid;
use crate::netlink_generic::{
    DumpSkb, GenlFamily, GenlOperation, GenlReply, NetlinkCallback, RequestContext,
    GENL_UNS_ADMIN_PERM,
};

/// The family id NARF registers `wireguard` under.
pub const WG_GENL_ID: u16 = 0x1F;
pub const WG_GENL_NAME: &str = "wireguard";
pub const WG_GENL_VERSION: u8 = 1;
pub const WG_KEY_LEN: usize = 32;

pub const WG_CMD_GET_DEVICE: u8 = 0;
pub const WG_CMD_SET_DEVICE: u8 = 1;

pub const WGDEVICE_F_REPLACE_PEERS: u32 = 1;
pub const WGPEER_F_REMOVE_ME: u32 = 1;
pub const WGPEER_F_REPLACE_ALLOWEDIPS: u32 = 2;
pub const WGPEER_F_UPDATE_ONLY: u32 = 4;
pub const WGALLOWEDIP_F_REMOVE_ME: u32 = 1;

pub const WGDEVICE_A_IFINDEX: u16 = 1;
pub const WGDEVICE_A_IFNAME: u16 = 2;
pub const WGDEVICE_A_PRIVATE_KEY: u16 = 3;
pub const WGDEVICE_A_PUBLIC_KEY: u16 = 4;
pub const WGDEVICE_A_FLAGS: u16 = 5;
pub const WGDEVICE_A_LISTEN_PORT: u16 = 6;
pub const WGDEVICE_A_FWMARK: u16 = 7;
pub const WGDEVICE_A_PEERS: u16 = 8;
const WGDEVICE_A_MAX: u16 = 8;

pub const WGPEER_A_PUBLIC_KEY: u16 = 1;
pub const WGPEER_A_PRESHARED_KEY: u16 = 2;
pub const WGPEER_A_FLAGS: u16 = 3;
pub const WGPEER_A_ENDPOINT: u16 = 4;
pub const WGPEER_A_PERSISTENT_KEEPALIVE_INTERVAL: u16 = 5;
pub const WGPEER_A_LAST_HANDSHAKE_TIME: u16 = 6;
pub const WGPEER_A_RX_BYTES: u16 = 7;
pub const WGPEER_A_TX_BYTES: u16 = 8;
pub const WGPEER_A_ALLOWEDIPS: u16 = 9;
pub const WGPEER_A_PROTOCOL_VERSION: u16 = 10;
const WGPEER_A_MAX: u16 = 10;

pub const WGALLOWEDIP_A_FAMILY: u16 = 1;
pub const WGALLOWEDIP_A_IPADDR: u16 = 2;
pub const WGALLOWEDIP_A_CIDR_MASK: u16 = 3;
pub const WGALLOWEDIP_A_FLAGS: u16 = 4;
const WGALLOWEDIP_A_MAX: u16 = 4;

const NLA_F_NESTED: u16 = 1 << 15;
const NLA_TYPE_MASK: u16 = !(3 << 14);
const ERANGE: i32 = 34;
const EMSGSIZE: i32 = 90;
/// `IFNAMSIZ`.
const IFNAMSIZ: usize = 16;

// ── attribute codec ─────────────────────────────────────────────────────

/// One attribute type's policy.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Pol {
    None,
    U8,
    U16,
    U32,
    U64,
    /// `NLA_POLICY_MASK(NLA_U32, mask)`.
    Mask(u32),
    Exact(usize),
    Min(usize),
    /// `NLA_NUL_STRING` of at most `IFNAMSIZ - 1` characters.
    IfName,
    Nested,
}

const DEVICE_POLICY: [Pol; WGDEVICE_A_MAX as usize + 1] = [
    Pol::None,
    Pol::U32,
    Pol::IfName,
    Pol::Exact(WG_KEY_LEN),
    Pol::Exact(WG_KEY_LEN),
    Pol::Mask(WGDEVICE_F_REPLACE_PEERS),
    Pol::U16,
    Pol::U32,
    Pol::Nested,
];
const PEER_POLICY: [Pol; WGPEER_A_MAX as usize + 1] = [
    Pol::None,
    Pol::Exact(WG_KEY_LEN),
    Pol::Exact(WG_KEY_LEN),
    Pol::Mask(WGPEER_F_REMOVE_ME | WGPEER_F_REPLACE_ALLOWEDIPS | WGPEER_F_UPDATE_ONLY),
    Pol::Min(16),
    Pol::U16,
    Pol::Exact(16),
    Pol::U64,
    Pol::U64,
    Pol::Nested,
    Pol::U32,
];
const ALLOWEDIP_POLICY: [Pol; WGALLOWEDIP_A_MAX as usize + 1] = [
    Pol::None,
    Pol::U16,
    Pol::Min(4),
    Pol::U8,
    Pol::Mask(WGALLOWEDIP_F_REMOVE_ME),
];

/// Iterate the attributes of `raw`: (type without flags, payload).
fn attrs(raw: &[u8]) -> impl Iterator<Item = (u16, &[u8])> + '_ {
    let mut off = 0usize;
    core::iter::from_fn(move || {
        if off + 4 > raw.len() {
            return None;
        }
        let len = usize::from(u16::from_ne_bytes([raw[off], raw[off + 1]]));
        if len < 4 || off + len > raw.len() {
            return None;
        }
        let ty = u16::from_ne_bytes([raw[off + 2], raw[off + 3]]) & NLA_TYPE_MASK;
        let payload = &raw[off + 4..off + len];
        off += (len + 3) & !3;
        Some((ty, payload))
    })
}

/// `nla_parse` with strict validation: an attribute past the policy is
/// -EINVAL, a fixed-size one of the wrong size -EINVAL (shorter than the
/// minimum: -ERANGE), a mask with undefined bits -EINVAL. The last copy of
/// a type wins.
fn parse<'a, const N: usize>(raw: &'a [u8], pol: &[Pol; N]) -> Result<[Option<&'a [u8]>; N], i32> {
    let mut tb = [None; N];
    for (ty, data) in attrs(raw) {
        let ty = usize::from(ty);
        if ty == 0 {
            continue;
        }
        if ty >= N {
            return Err(EINVAL);
        }
        let len = data.len();
        let ok = match pol[ty] {
            Pol::None | Pol::Nested => Ok(()),
            Pol::U8 => fixed(len, 1),
            Pol::U16 => fixed(len, 2),
            Pol::U32 => fixed(len, 4),
            Pol::U64 => fixed(len, 8),
            Pol::Mask(mask) => fixed(len, 4).and_then(|()| {
                let v = u32::from_ne_bytes([data[0], data[1], data[2], data[3]]);
                if v & !mask != 0 {
                    Err(EINVAL)
                } else {
                    Ok(())
                }
            }),
            Pol::Exact(n) => {
                if len == n {
                    Ok(())
                } else {
                    Err(EINVAL)
                }
            }
            Pol::Min(n) => {
                if len >= n {
                    Ok(())
                } else {
                    Err(EINVAL)
                }
            }
            Pol::IfName => match data.iter().position(|b| *b == 0) {
                Some(end) if end < IFNAMSIZ => Ok(()),
                // Not NUL-terminated, or longer than IFNAMSIZ - 1.
                _ => Err(if len >= IFNAMSIZ { ERANGE } else { EINVAL }),
            },
        };
        ok?;
        tb[ty] = Some(data);
    }
    Ok(tb)
}

fn fixed(len: usize, n: usize) -> Result<(), i32> {
    if len < n {
        Err(ERANGE)
    } else if len != n {
        Err(EINVAL)
    } else {
        Ok(())
    }
}

fn u16_of(d: &[u8]) -> u16 {
    u16::from_ne_bytes([d[0], d[1]])
}

fn u32_of(d: &[u8]) -> u32 {
    u32::from_ne_bytes([d[0], d[1], d[2], d[3]])
}

fn key_of(d: &[u8]) -> Option<[u8; 32]> {
    d.try_into().ok()
}

fn ifname_of(d: &[u8]) -> Option<&str> {
    let end = d.iter().position(|b| *b == 0).unwrap_or(d.len());
    core::str::from_utf8(&d[..end]).ok()
}

/// Attribute builder.
#[derive(Debug, Default)]
struct Attrs(Vec<u8>);

impl Attrs {
    fn put(&mut self, ty: u16, data: &[u8]) {
        self.0
            .extend_from_slice(&((4 + data.len()) as u16).to_ne_bytes());
        self.0.extend_from_slice(&ty.to_ne_bytes());
        self.0.extend_from_slice(data);
        self.0.resize((self.0.len() + 3) & !3, 0);
    }

    fn nest(&mut self, ty: u16, inner: &[u8]) {
        self.put(ty | NLA_F_NESTED, inner);
    }

    fn len(&self) -> usize {
        self.0.len()
    }

    fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

/// The size of an attribute with `payload` bytes.
fn attr_size(payload: usize) -> usize {
    (4 + payload + 3) & !3
}

// ── family ──────────────────────────────────────────────────────────────

const UNS_DO: u32 = GENL_UNS_ADMIN_PERM | (1 << 1);
const UNS_DUMP: u32 = GENL_UNS_ADMIN_PERM | (1 << 2);

/// `wireguard_nl_ops`.
static OPS: &[GenlOperation] = &[
    GenlOperation {
        command: WG_CMD_GET_DEVICE,
        flags: UNS_DUMP,
    },
    GenlOperation {
        command: WG_CMD_SET_DEVICE,
        flags: UNS_DO,
    },
];

fn no_context_handler(_: u8, _: &[u8], _: bool) -> Result<Vec<GenlReply>, i32> {
    Err(EOPNOTSUPP)
}

/// `genl_register_family(&genl_family)` (`wg_genetlink_init`); idempotent.
pub fn ensure_registered() {
    if crate::netlink_generic::register_family(GenlFamily {
        id: WG_GENL_ID,
        name: WG_GENL_NAME,
        version: WG_GENL_VERSION,
        max_attr: u32::from(WGDEVICE_A_MAX),
        operations: OPS,
        groups: &[],
        handler: no_context_handler,
    }) {
        let _ = crate::netlink_generic::register_context_handler(WG_GENL_ID, handle);
        let _ = crate::netlink_generic::register_dump_handler(
            WG_GENL_ID,
            WG_CMD_GET_DEVICE,
            get_device_dumpit,
        );
    }
}

/// `lookup_interface`: exactly one of ifindex / ifname, in the requester's
/// namespace, of kind `wireguard`.
fn lookup_interface(tb: &[Option<&[u8]>], ctx: &RequestContext<'_>) -> Result<Arc<WgDevice>, i32> {
    let ifindex = tb[usize::from(WGDEVICE_A_IFINDEX)];
    let ifname = tb[usize::from(WGDEVICE_A_IFNAME)];
    if ifindex.is_some() == ifname.is_some() {
        return Err(EBADR);
    }
    let netdev = if let Some(i) = ifindex {
        crate::iface::by_index_in(ctx.net_ns_id, u32_of(i))
    } else {
        ifname
            .and_then(ifname_of)
            .and_then(|n| crate::iface::dev_get_by_name(ctx.net_ns_id, n))
    };
    let netdev = netdev.ok_or(ENODEV)?;
    by_uid(netdev.uid).ok_or(EOPNOTSUPP)
}

fn handle(
    command: u8,
    raw: &[u8],
    _dump: bool,
    ctx: RequestContext<'_>,
) -> Result<Vec<GenlReply>, i32> {
    match command {
        WG_CMD_SET_DEVICE => {
            let mut raw = Vec::from(raw);
            let r = set_device(&raw, &ctx);
            // The request carried private / preshared keys.
            raw.zeroize();
            r.map(|()| Vec::new())
        }
        _ => Err(EOPNOTSUPP),
    }
}

// ── WG_CMD_GET_DEVICE ───────────────────────────────────────────────────

/// `cb->args` layout of a dump in progress.
const ARG_DEV: usize = 0;
/// [`PHASE_HEAD`] (nothing sent yet), [`PHASE_PEERS`] or [`PHASE_DONE`].
const ARG_PHASE: usize = 1;
const PHASE_HEAD: u64 = 0;
const PHASE_PEERS: u64 = 1;
const PHASE_DONE: u64 = 2;
/// The id of the last peer dumped completely (`ctx->next_peer`).
const ARG_CURSOR: usize = 2;
/// The allowed-IPs generation while a peer is split (`allowedips_seq`).
const ARG_AIP_SEQ: usize = 3;
/// The allowed IP to resume at (`next_allowedip`), as a position.
const ARG_AIP_POS: usize = 4;
/// The peer whose allowed IPs are being continued (0: none).
const ARG_AIP_PEER: usize = 5;

fn put_allowedip(out: &mut Attrs, ip: &AllowedIp) {
    let mut a = Attrs::default();
    match ip {
        AllowedIp::V4(addr, cidr) => {
            a.put(WGALLOWEDIP_A_CIDR_MASK, &[*cidr]);
            a.put(WGALLOWEDIP_A_FAMILY, &AF_INET.to_ne_bytes());
            a.put(WGALLOWEDIP_A_IPADDR, addr);
        }
        AllowedIp::V6(addr, cidr) => {
            a.put(WGALLOWEDIP_A_CIDR_MASK, &[*cidr]);
            a.put(WGALLOWEDIP_A_FAMILY, &AF_INET6.to_ne_bytes());
            a.put(WGALLOWEDIP_A_IPADDR, addr);
        }
    }
    out.nest(0, &a.0);
}

/// The peer's own attributes (`get_peer` before the allowed IPs); only
/// the public key when its allowed IPs are being continued.
fn peer_head(p: &PeerSnapshot, continuing: bool) -> Attrs {
    let mut a = Attrs::default();
    a.put(WGPEER_A_PUBLIC_KEY, &p.public_key);
    if continuing {
        return a;
    }
    a.put(WGPEER_A_PRESHARED_KEY, &*p.preshared_key);
    let mut ts = [0u8; 16];
    ts[..8].copy_from_slice(&p.last_handshake.0.to_ne_bytes());
    ts[8..].copy_from_slice(&p.last_handshake.1.to_ne_bytes());
    a.put(WGPEER_A_LAST_HANDSHAKE_TIME, &ts);
    a.put(
        WGPEER_A_PERSISTENT_KEEPALIVE_INTERVAL,
        &p.persistent_keepalive.to_ne_bytes(),
    );
    a.put(WGPEER_A_TX_BYTES, &p.tx_bytes.to_ne_bytes());
    a.put(WGPEER_A_RX_BYTES, &p.rx_bytes.to_ne_bytes());
    a.put(WGPEER_A_PROTOCOL_VERSION, &1u32.to_ne_bytes());
    if let Some(ep) = &p.endpoint {
        a.put(WGPEER_A_ENDPOINT, &ep.to_sockaddr());
    }
    a
}

fn device_head(d: &DeviceSnapshot) -> Attrs {
    let mut a = Attrs::default();
    a.put(WGDEVICE_A_LISTEN_PORT, &d.listen_port.to_ne_bytes());
    a.put(WGDEVICE_A_FWMARK, &d.fwmark.to_ne_bytes());
    a.put(WGDEVICE_A_IFINDEX, &d.ifindex.to_ne_bytes());
    let mut name = Vec::from(crate::iface::ifname_of(&d.name).as_bytes());
    name.push(0);
    a.put(WGDEVICE_A_IFNAME, &name);
    if let (Some(private), Some(public)) = (&d.private_key, &d.public_key) {
        a.put(WGDEVICE_A_PRIVATE_KEY, &**private);
        a.put(WGDEVICE_A_PUBLIC_KEY, public);
    }
    a
}

/// `wg_get_device_start` + `wg_get_device_dumpit`: one message per pass,
/// the device's attributes in the first, then as many peers as fit; a
/// peer whose allowed IPs do not fit is continued in the next message
/// (its public key repeated), unless the allowed IPs changed meanwhile.
fn get_device_dumpit(
    _: u8,
    raw: &[u8],
    skb: &mut DumpSkb,
    cb: &mut NetlinkCallback,
    ctx: RequestContext<'_>,
) -> Result<(), i32> {
    if cb.args[ARG_PHASE] == PHASE_DONE {
        return Ok(());
    }
    if !ctx.capable {
        return Err(EPERM);
    }
    let dev = if cb.args[ARG_DEV] == 0 {
        let tb = parse(raw, &DEVICE_POLICY)?;
        let dev = lookup_interface(&tb, &ctx)?;
        cb.args[ARG_DEV] = u64::from(dev.uid.raw());
        dev
    } else {
        by_uid(DevUid::from_raw(cb.args[ARG_DEV] as u32)).ok_or(ENODEV)?
    };
    let snap = dev.snapshot();
    cb.seq = snap.update_gen;
    let room = skb.tailroom();
    let fresh = cb.args[ARG_PHASE] == PHASE_HEAD;
    let mut msg = if fresh {
        device_head(&snap)
    } else {
        Attrs::default()
    };

    // Where this pass starts: after the cursor; a cursor peer that went
    // away ends the dump (the generation tells userspace to retry).
    let start = if cb.args[ARG_CURSOR] == 0 {
        Some(0)
    } else {
        snap.peers
            .iter()
            .position(|p| p.id == cb.args[ARG_CURSOR])
            .map(|i| i + 1)
    };
    if start.is_none() {
        // The peer the last message ended at is gone: end here; the
        // changed generation marks the dump inconsistent.
        cb.args[ARG_PHASE] = PHASE_DONE;
        return Ok(());
    }
    let mut done = true;
    let mut peers = Attrs::default();
    let mut cursor = cb.args[ARG_CURSOR];
    let mut cont: Option<(u64, u64, u64)> = None;
    if let Some(start) = start {
        for p in &snap.peers[start..] {
            let continuing = cb.args[ARG_AIP_PEER] == p.id;
            let head = peer_head(p, continuing);
            let base = msg.len() + attr_size(peers.len());
            if base + attr_size(head.len()) > room {
                done = false;
                break;
            }
            let first = if continuing {
                if cb.args[ARG_AIP_SEQ] != snap.allowedips_seq {
                    // The allowed IPs changed under the split: stop listing
                    // them (`goto no_allowedips`).
                    p.allowed_ips.len()
                } else {
                    cb.args[ARG_AIP_POS] as usize
                }
            } else {
                0
            };
            let mut list = Attrs::default();
            let mut next = first;
            let mut partial = false;
            for ip in p.allowed_ips.iter().skip(first) {
                let mut one = Attrs::default();
                put_allowedip(&mut one, ip);
                let size = base + attr_size(head.len() + attr_size(list.len() + one.len()));
                if size > room {
                    partial = true;
                    break;
                }
                list.0.extend_from_slice(&one.0);
                next += 1;
            }
            let mut peer = head;
            if first < p.allowed_ips.len() {
                peer.nest(WGPEER_A_ALLOWEDIPS, &list.0);
            }
            peers.nest(0, &peer.0);
            if partial {
                cont = Some((p.id, next as u64, snap.allowedips_seq));
                done = false;
                break;
            }
            cursor = p.id;
        }
        if !peers.is_empty() {
            msg.nest(WGDEVICE_A_PEERS, &peers.0);
        }
    }
    if !done && !fresh && peers.is_empty() {
        // Not even one peer fits an empty message: no progress is
        // possible.
        return Err(EMSGSIZE);
    }
    let reply = GenlReply {
        command: WG_CMD_GET_DEVICE,
        attrs: msg.0,
    };
    if !skb.put(cb, reply, true) {
        return Err(EMSGSIZE);
    }
    if done {
        cb.args[ARG_PHASE] = PHASE_DONE;
        return Ok(());
    }
    cb.args[ARG_PHASE] = PHASE_PEERS;
    cb.args[ARG_CURSOR] = cursor;
    match cont {
        Some((peer, pos, seq)) => {
            cb.args[ARG_AIP_PEER] = peer;
            cb.args[ARG_AIP_POS] = pos;
            cb.args[ARG_AIP_SEQ] = seq;
        }
        None => {
            cb.args[ARG_AIP_PEER] = 0;
            cb.args[ARG_AIP_POS] = 0;
            cb.args[ARG_AIP_SEQ] = 0;
        }
    }
    Ok(())
}

// ── WG_CMD_SET_DEVICE ───────────────────────────────────────────────────

/// `wg_set_device_doit`.
fn set_device(raw: &[u8], ctx: &RequestContext<'_>) -> Result<(), i32> {
    if !ctx.capable {
        return Err(EPERM);
    }
    let tb = parse(raw, &DEVICE_POLICY)?;
    let dev = lookup_interface(&tb, ctx)?;
    let flags = tb[usize::from(WGDEVICE_A_FLAGS)].map_or(0, u32_of);
    let port = tb[usize::from(WGDEVICE_A_LISTEN_PORT)];
    let fwmark = tb[usize::from(WGDEVICE_A_FWMARK)];
    if port.is_some() || fwmark.is_some() {
        // CAP_NET_ADMIN over the namespace holding the socket.
        let allowed = match dev.creating_net() {
            None => false,
            Some(ns) if ns == ctx.net_ns_id => ctx.net_admin,
            Some(_) => ctx.init_net_admin,
        };
        if !allowed {
            return Err(EPERM);
        }
    }
    dev.configuration_changed();
    if let Some(m) = fwmark {
        dev.set_fwmark(u32_of(m));
    }
    if let Some(p) = port {
        dev.set_listen_port(u16_of(p))?;
    }
    if flags & WGDEVICE_F_REPLACE_PEERS != 0 {
        dev.remove_all_peers();
    }
    if let Some(k) = tb[usize::from(WGDEVICE_A_PRIVATE_KEY)].and_then(key_of) {
        let mut k = zeroize::Zeroizing::new(k);
        dev.set_private_key(&k);
        k.zeroize();
    }
    if let Some(peers) = tb[usize::from(WGDEVICE_A_PEERS)] {
        for (_, peer) in attrs(peers) {
            let ptb = parse(peer, &PEER_POLICY)?;
            set_peer(&dev, &ptb)?;
        }
    }
    Ok(())
}

/// `set_peer`.
fn set_peer(
    dev: &Arc<WgDevice>,
    tb: &[Option<&[u8]>; WGPEER_A_MAX as usize + 1],
) -> Result<(), i32> {
    let public_key = tb[usize::from(WGPEER_A_PUBLIC_KEY)]
        .and_then(key_of)
        .ok_or(EINVAL)?;
    let psk = tb[usize::from(WGPEER_A_PRESHARED_KEY)]
        .and_then(key_of)
        .map(zeroize::Zeroizing::new);
    let mut flags = tb[usize::from(WGPEER_A_FLAGS)].map_or(0, u32_of);
    if let Some(v) = tb[usize::from(WGPEER_A_PROTOCOL_VERSION)] {
        if u32_of(v) != 1 {
            return Err(EPFNOSUPPORT);
        }
    }
    let peer = match dev.peer_by_key(&public_key) {
        Some(p) => p,
        None => {
            if flags & (WGPEER_F_REMOVE_ME | WGPEER_F_UPDATE_ONLY) != 0 {
                return Ok(());
            }
            // A new peer has no allowed IPs to replace.
            flags &= !WGPEER_F_REPLACE_ALLOWEDIPS;
            // A peer with the device's own public key is silently ignored.
            if dev.is_own_public_key(&public_key) {
                return Ok(());
            }
            dev.create_peer(&public_key, psk.as_deref())?
        }
    };
    if flags & WGPEER_F_REMOVE_ME != 0 {
        dev.remove_peer(&peer);
        return Ok(());
    }
    if let Some(psk) = &psk {
        peer.set_preshared_key(psk);
    }
    if let Some(ep) = tb[usize::from(WGPEER_A_ENDPOINT)].and_then(Endpoint::from_sockaddr) {
        peer.set_endpoint(ep);
    }
    if flags & WGPEER_F_REPLACE_ALLOWEDIPS != 0 {
        dev.allowedips_clear_peer(&peer);
    }
    if let Some(list) = tb[usize::from(WGPEER_A_ALLOWEDIPS)] {
        for (_, entry) in attrs(list) {
            let atb = parse(entry, &ALLOWEDIP_POLICY)?;
            set_allowedip(dev, &peer, &atb)?;
        }
    }
    let mut keepalive = false;
    if let Some(k) = tb[usize::from(WGPEER_A_PERSISTENT_KEEPALIVE_INTERVAL)] {
        keepalive = peer.set_persistent_keepalive(u16_of(k));
    }
    dev.configuration_changed();
    device::after_peer_update(dev, &peer, keepalive);
    Ok(())
}

/// `set_allowedip`: family, address and prefix length are all required;
/// an address of the wrong size for its family, or a prefix past the
/// family's width, is -EINVAL.
fn set_allowedip(
    dev: &WgDevice,
    peer: &device::Peer,
    tb: &[Option<&[u8]>; WGALLOWEDIP_A_MAX as usize + 1],
) -> Result<(), i32> {
    let (Some(family), Some(addr), Some(cidr)) = (
        tb[usize::from(WGALLOWEDIP_A_FAMILY)],
        tb[usize::from(WGALLOWEDIP_A_IPADDR)],
        tb[usize::from(WGALLOWEDIP_A_CIDR_MASK)],
    ) else {
        return Err(EINVAL);
    };
    let flags = tb[usize::from(WGALLOWEDIP_A_FLAGS)].map_or(0, u32_of);
    let cidr = cidr[0];
    let ip = match (u16_of(family), addr.len()) {
        (AF_INET, 4) if cidr <= 32 => AllowedIp::V4(addr.try_into().map_err(|_| EINVAL)?, cidr),
        (AF_INET6, 16) if cidr <= 128 => AllowedIp::V6(addr.try_into().map_err(|_| EINVAL)?, cidr),
        _ => return Err(EINVAL),
    };
    if flags & WGALLOWEDIP_F_REMOVE_ME != 0 {
        dev.allowedip_remove(peer, ip)
    } else {
        dev.allowedip_insert(peer, ip)
    }
}

// ── request builders (tests and in-kernel users) ─────────────────────────

/// Build attributes for requests: `WGDEVICE_A_*` level.
#[derive(Debug, Default)]
pub struct SetDeviceBuilder {
    attrs: Attrs,
    peers: Attrs,
}

/// One `WGPEER_A_*` nest.
#[derive(Debug, Default)]
pub struct PeerBuilder {
    attrs: Attrs,
    ips: Attrs,
}

impl SetDeviceBuilder {
    pub fn ifname(mut self, name: &str) -> Self {
        let mut n = Vec::from(name.as_bytes());
        n.push(0);
        self.attrs.put(WGDEVICE_A_IFNAME, &n);
        self
    }

    pub fn ifindex(mut self, i: u32) -> Self {
        self.attrs.put(WGDEVICE_A_IFINDEX, &i.to_ne_bytes());
        self
    }

    pub fn private_key(mut self, k: &[u8; 32]) -> Self {
        self.attrs.put(WGDEVICE_A_PRIVATE_KEY, k);
        self
    }

    pub fn listen_port(mut self, p: u16) -> Self {
        self.attrs.put(WGDEVICE_A_LISTEN_PORT, &p.to_ne_bytes());
        self
    }

    pub fn fwmark(mut self, m: u32) -> Self {
        self.attrs.put(WGDEVICE_A_FWMARK, &m.to_ne_bytes());
        self
    }

    pub fn flags(mut self, f: u32) -> Self {
        self.attrs.put(WGDEVICE_A_FLAGS, &f.to_ne_bytes());
        self
    }

    /// A raw attribute (malformed-request tests).
    pub fn raw(mut self, ty: u16, data: &[u8]) -> Self {
        self.attrs.put(ty, data);
        self
    }

    pub fn peer(mut self, p: PeerBuilder) -> Self {
        let mut a = p.attrs;
        if !p.ips.is_empty() {
            a.nest(WGPEER_A_ALLOWEDIPS, &p.ips.0);
        }
        self.peers.nest(0, &a.0);
        self
    }

    pub fn build(mut self) -> Vec<u8> {
        if !self.peers.is_empty() {
            let peers = core::mem::take(&mut self.peers);
            self.attrs.nest(WGDEVICE_A_PEERS, &peers.0);
        }
        self.attrs.0
    }
}

impl PeerBuilder {
    pub fn new(public_key: &[u8; 32]) -> Self {
        let mut p = Self::default();
        p.attrs.put(WGPEER_A_PUBLIC_KEY, public_key);
        p
    }

    pub fn preshared_key(mut self, k: &[u8; 32]) -> Self {
        self.attrs.put(WGPEER_A_PRESHARED_KEY, k);
        self
    }

    pub fn flags(mut self, f: u32) -> Self {
        self.attrs.put(WGPEER_A_FLAGS, &f.to_ne_bytes());
        self
    }

    pub fn endpoint(mut self, ep: &Endpoint) -> Self {
        self.attrs.put(WGPEER_A_ENDPOINT, &ep.to_sockaddr());
        self
    }

    pub fn persistent_keepalive(mut self, s: u16) -> Self {
        self.attrs
            .put(WGPEER_A_PERSISTENT_KEEPALIVE_INTERVAL, &s.to_ne_bytes());
        self
    }

    pub fn protocol_version(mut self, v: u32) -> Self {
        self.attrs.put(WGPEER_A_PROTOCOL_VERSION, &v.to_ne_bytes());
        self
    }

    pub fn allowed_ip(mut self, ip: AllowedIp, remove: bool) -> Self {
        let mut a = Attrs::default();
        let (family, addr, cidr): (u16, &[u8], u8) = match &ip {
            AllowedIp::V4(x, c) => (AF_INET, x, *c),
            AllowedIp::V6(x, c) => (AF_INET6, x, *c),
        };
        a.put(WGALLOWEDIP_A_FAMILY, &family.to_ne_bytes());
        a.put(WGALLOWEDIP_A_IPADDR, addr);
        a.put(WGALLOWEDIP_A_CIDR_MASK, &[cidr]);
        if remove {
            a.put(WGALLOWEDIP_A_FLAGS, &WGALLOWEDIP_F_REMOVE_ME.to_ne_bytes());
        }
        self.ips.nest(0, &a.0);
        self
    }
}

// ── reply parsing (tests and in-kernel users) ────────────────────────────

/// A peer read back from `WG_CMD_GET_DEVICE` messages.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ParsedPeer {
    pub public_key: [u8; 32],
    pub preshared_key: Option<[u8; 32]>,
    pub endpoint: Option<Endpoint>,
    pub persistent_keepalive: Option<u16>,
    pub last_handshake: Option<(i64, i64)>,
    pub rx_bytes: Option<u64>,
    pub tx_bytes: Option<u64>,
    pub protocol_version: Option<u32>,
    pub allowed_ips: Vec<AllowedIp>,
}

/// A device read back from `WG_CMD_GET_DEVICE` messages, peers split over
/// messages merged as `wg` merges them.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ParsedDevice {
    pub ifindex: Option<u32>,
    pub ifname: Option<alloc::string::String>,
    pub private_key: Option<[u8; 32]>,
    pub public_key: Option<[u8; 32]>,
    pub listen_port: Option<u16>,
    pub fwmark: Option<u32>,
    pub peers: Vec<ParsedPeer>,
}

impl ParsedDevice {
    /// Merge one message's attributes (the genl payload after the header).
    pub fn merge(&mut self, raw: &[u8]) {
        for (ty, d) in attrs(raw) {
            match ty {
                WGDEVICE_A_IFINDEX if d.len() == 4 => self.ifindex = Some(u32_of(d)),
                WGDEVICE_A_IFNAME => self.ifname = ifname_of(d).map(alloc::string::String::from),
                WGDEVICE_A_PRIVATE_KEY => self.private_key = key_of(d),
                WGDEVICE_A_PUBLIC_KEY => self.public_key = key_of(d),
                WGDEVICE_A_LISTEN_PORT if d.len() == 2 => self.listen_port = Some(u16_of(d)),
                WGDEVICE_A_FWMARK if d.len() == 4 => self.fwmark = Some(u32_of(d)),
                WGDEVICE_A_PEERS => {
                    for (_, p) in attrs(d) {
                        self.merge_peer(p);
                    }
                }
                _ => {}
            }
        }
    }

    fn merge_peer(&mut self, raw: &[u8]) {
        let mut p = ParsedPeer::default();
        let mut ips = Vec::new();
        for (ty, d) in attrs(raw) {
            match ty {
                WGPEER_A_PUBLIC_KEY => p.public_key = key_of(d).unwrap_or([0; 32]),
                WGPEER_A_PRESHARED_KEY => p.preshared_key = key_of(d),
                WGPEER_A_ENDPOINT => p.endpoint = Endpoint::from_sockaddr(d),
                WGPEER_A_PERSISTENT_KEEPALIVE_INTERVAL if d.len() == 2 => {
                    p.persistent_keepalive = Some(u16_of(d))
                }
                WGPEER_A_LAST_HANDSHAKE_TIME if d.len() == 16 => {
                    p.last_handshake = Some((
                        i64::from_ne_bytes(d[..8].try_into().unwrap_or([0; 8])),
                        i64::from_ne_bytes(d[8..].try_into().unwrap_or([0; 8])),
                    ))
                }
                WGPEER_A_RX_BYTES if d.len() == 8 => {
                    p.rx_bytes = Some(u64::from_ne_bytes(d.try_into().unwrap_or([0; 8])))
                }
                WGPEER_A_TX_BYTES if d.len() == 8 => {
                    p.tx_bytes = Some(u64::from_ne_bytes(d.try_into().unwrap_or([0; 8])))
                }
                WGPEER_A_PROTOCOL_VERSION if d.len() == 4 => p.protocol_version = Some(u32_of(d)),
                WGPEER_A_ALLOWEDIPS => {
                    for (_, e) in attrs(d) {
                        let mut fam = 0u16;
                        let mut addr: &[u8] = &[];
                        let mut cidr = 0u8;
                        for (t, v) in attrs(e) {
                            match t {
                                WGALLOWEDIP_A_FAMILY if v.len() == 2 => fam = u16_of(v),
                                WGALLOWEDIP_A_IPADDR => addr = v,
                                WGALLOWEDIP_A_CIDR_MASK if v.len() == 1 => cidr = v[0],
                                _ => {}
                            }
                        }
                        match (fam, addr.len()) {
                            (AF_INET, 4) => {
                                ips.push(AllowedIp::V4(addr.try_into().unwrap_or([0; 4]), cidr))
                            }
                            (AF_INET6, 16) => {
                                ips.push(AllowedIp::V6(addr.try_into().unwrap_or([0; 16]), cidr))
                            }
                            _ => {}
                        }
                    }
                }
                _ => {}
            }
        }
        // A continued peer repeats its public key: append to it.
        if let Some(last) = self.peers.last_mut() {
            if last.public_key == p.public_key && p.preshared_key.is_none() {
                last.allowed_ips.extend(ips);
                return;
            }
        }
        p.allowed_ips = ips;
        self.peers.push(p);
    }
}
