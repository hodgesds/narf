// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Segment routing (RFC 8754; `ipv6_srh_rcv`, net/ipv6/exthdrs.c, net/ipv6/seg6.c and
//! net/ipv6/seg6_hmac.c of v6.17): a device where `net.ipv6.conf.{all,<dev>}.seg6_enabled`
//! are both on takes packets that this host is a segment of, and sends them on to the next.
//! `seg6_require_hmac` says whether they are to be signed, with one of the keys that the
//! generic netlink family `SEG6` sets.

use alloc::vec::Vec;
use core::ops::Bound;

use narf_lib::sysctl::ipv6::{self as sysctl, Key};

use super::exthdrs::{least, Chain, Step, HEADER_FIELD, SRC_AT};
use super::mib::Ip6;
use crate::iface;
use crate::ipv6_stack::Icmp6ErrorKind;
use crate::macsec::genl::{get_u32, get_u8, parse, Pol};
use crate::netlink_generic::{
    register_context_handler, register_dump_handler, register_family, DumpSkb, GenlFamily,
    GenlOperation, GenlReply, NetlinkCallback, RequestContext, GENL_ADMIN_PERM,
};
use crate::per_net::PerNet;
use crate::softnet;
use crate::tcb_map::TcbMap;

// ── The header ──────────────────────────────────────────────────────────

/// Offsets in `struct ipv6_sr_hdr`.
const SEGMENTS_LEFT: usize = 3;
const FIRST_SEGMENT: usize = 4;
const FLAGS: usize = 5;
const SEGMENTS: usize = 8;

/// `NEXTHDR_IPV4`, `NEXTHDR_IPV6`: a packet is behind the header.
const IPV4: u8 = 4;
const IPV6: u8 = 41;

/// `SR6_FLAG1_HMAC`: the last of its options signs it.
const SIGNED: u8 = 1 << 3;
/// `struct sr6_tlv_hmac`: its type and length, how long it is, and what of it is the
/// signature.
const HMAC_TLV: [u8; 2] = [5, 38];
const HMAC_TLV_LEN: usize = 40;
const HMAC_LEN: usize = 32;

/// `ipv6_srh_rcv`: the segment routing header of `len` bytes is next in `chain`.
pub(super) fn receive(chain: &mut Chain<'_>, len: usize) -> Step {
    let at = chain.at;
    let taken = least(chain.net_ns_id, chain.iface, Key::Seg6Enabled) != 0;
    if !taken || !is_signed_well(chain, len) {
        return Step::Done;
    }
    loop {
        let left = usize::from(chain.packet[at + SEGMENTS_LEFT]);
        if left == 0 {
            break;
        }
        if left >= usize::from(chain.packet[at + 1] >> 1) {
            chain.count(Ip6::InHdrErrors);
            let pointer = (at + SEGMENTS_LEFT) as u32;
            chain.tell(Icmp6ErrorKind::ParameterProblem(HEADER_FIELD, pointer));
            return Step::Done;
        }
        let segment = chain.addr(at + SEGMENTS + (left - 1) * 16);
        chain.packet.to_mut()[at + SEGMENTS_LEFT] -= 1;
        chain.set_dst(&segment);
        if !chain.go_on() {
            return Step::Done;
        }
    }
    if !matches!(chain.packet[at], IPV6 | IPV4) {
        chain.pass_route(len);
        return Step::Next;
    }
    take_out(chain, len)
}

/// The end of a route takes the packet out that is behind its header of `len` bytes, which
/// then comes in on the same device, as a packet of the protocol that the header names.
pub(super) fn take_out(chain: &Chain<'_>, len: usize) -> Step {
    let version = if chain.packet[chain.at] == IPV4 { 4 } else { 6 };
    let inner = chain.packet.get(chain.at + len..).unwrap_or_default();
    let is_one = inner.first().is_some_and(|first| first >> 4 == version);
    let dev = iface::lookup_in(chain.net_ns_id, chain.iface);
    if let Some(dev) = dev.filter(|_| is_one) {
        let entry = softnet::Entry::Decapsulated {
            csum_unnecessary: false,
        };
        softnet::netif_rx(&dev, inner.to_vec(), entry);
    }
    Step::Done
}

/// `seg6_hmac_validate_skb`: whether the header of `len` bytes is signed as
/// `seg6_require_hmac` of the device asks: above 0 it has to be, at 0 it need not, but not
/// wrongly, and below 0 nobody looks.
fn is_signed_well(chain: &Chain<'_>, len: usize) -> bool {
    let require = sysctl::device_in(chain.net_ns_id, chain.iface, Key::Seg6RequireHmac);
    let header = &chain.packet[chain.at..chain.at + len];
    let Some(tlv) = signature(header) else {
        return require <= 0;
    };
    if require < 0 {
        return true;
    }
    let id = u32::from_be_bytes([tlv[4], tlv[5], tlv[6], tlv[7]]);
    let source = &chain.packet[SRC_AT..SRC_AT + 16];
    let known = HMAC_KEYS.of(chain.net_ns_id).lock().get(&id).copied();
    let sum = known.and_then(|key| key.sign(id, source, header));
    sum.is_some_and(|sum| crate::xfrm::algo::ct_eq(&sum, &tlv[HMAC_TLV_LEN - HMAC_LEN..]))
}

/// `seg6_get_tlv_hmac`.
fn signature(header: &[u8]) -> Option<&[u8]> {
    let behind = (usize::from(header[FIRST_SEGMENT]) + 1) * 2 + 5;
    if usize::from(header[1]) < behind || header[FLAGS] & SIGNED == 0 {
        return None;
    }
    let tlv = header.get(header.len() - HMAC_TLV_LEN..)?;
    (tlv[..2] == HMAC_TLV).then_some(tlv)
}

// ── Its keys ────────────────────────────────────────────────────────────

/// `SEG6_HMAC_SECRET_LEN`.
const SECRET_LEN: usize = 64;
/// `SEG6_HMAC_RING_SIZE`: what is signed is shorter.
const MOST_SIGNED: usize = 256;

/// `struct seg6_hmac_info`.
#[derive(Clone, Copy)]
struct HmacKey {
    secret: [u8; SECRET_LEN],
    len: u8,
    algorithm: u8,
}

impl HmacKey {
    /// `hmac_algos`.
    fn name(algorithm: u8) -> Option<&'static str> {
        match algorithm {
            1 => Some("hmac(sha1)"),
            2 => Some("hmac(sha256)"),
            _ => None,
        }
    }

    fn secret(&self) -> &[u8] {
        &self.secret[..usize::from(self.len)]
    }

    /// `seg6_hmac_compute`: the signature with this key, the one numbered `id`, of the
    /// source, the first segment, the flags and the segments of `header`.
    fn sign(&self, id: u32, source: &[u8], header: &[u8]) -> Option<[u8; HMAC_LEN]> {
        let segments = SEGMENTS + (usize::from(header[FIRST_SEGMENT]) + 1) * 16;
        let mut text = Vec::with_capacity(MOST_SIGNED);
        text.extend_from_slice(source);
        text.extend_from_slice(&header[FIRST_SEGMENT..FIRST_SEGMENT + 2]);
        text.extend_from_slice(&id.to_be_bytes());
        text.extend_from_slice(header.get(SEGMENTS..segments)?);
        if text.len() >= MOST_SIGNED {
            return None;
        }
        let mut tfm = narf_crypto::api::alloc_hash(Self::name(self.algorithm)?).ok()?;
        tfm.setkey(self.secret()).ok()?;
        let sum = tfm.digest_sync(&text).ok()?;
        let mut out = [0; HMAC_LEN];
        let len = sum.len().min(HMAC_LEN);
        out[..len].copy_from_slice(&sum[..len]);
        Some(out)
    }
}

/// `sdata->hmac_infos`, by the number of the key.
static HMAC_KEYS: PerNet<TcbMap<u32, HmacKey>> = PerNet::new(TcbMap::new());

/// `struct seg6_pernet_data`: the source of the packets that this host puts others into.
#[derive(Clone, Copy, Default)]
struct TunnelSource([u8; 16]);
static TUNNEL_SOURCE: PerNet<TunnelSource> = PerNet::new(TunnelSource([0; 16]));

pub(super) fn remove_namespace(net_ns_id: u64) {
    HMAC_KEYS.remove(net_ns_id);
    TUNNEL_SOURCE.remove(net_ns_id);
}

// ── The generic netlink family ──────────────────────────────────────────

const FAMILY: u16 = 0x21;

const CMD_SETHMAC: u8 = 1;
const CMD_DUMPHMAC: u8 = 2;
const CMD_SET_TUNSRC: u8 = 3;
const CMD_GET_TUNSRC: u8 = 4;

const ATTR_DST: u16 = 1;
const ATTR_HMACKEYID: u16 = 3;
const ATTR_SECRET: u16 = 4;
const ATTR_SECRETLEN: u16 = 5;
const ATTR_ALGID: u16 = 6;
const ATTR_MAX: usize = 7;

/// `seg6_genl_policy`.
const POLICY: [Pol; ATTR_MAX + 1] = [
    Pol::None,
    Pol::MaxLen(16),
    Pol::U32,
    Pol::U32,
    Pol::None,
    Pol::U8(0, u8::MAX),
    Pol::U8(0, u8::MAX),
    Pol::Nested,
];

/// `GENL_CMD_CAP_DO`, `GENL_CMD_CAP_DUMP`.
const DO: u32 = 1 << 1;
const DUMP: u32 = 1 << 2;

const OPERATIONS: &[GenlOperation] = &[
    GenlOperation {
        command: CMD_SETHMAC,
        flags: DO | GENL_ADMIN_PERM,
    },
    GenlOperation {
        command: CMD_DUMPHMAC,
        flags: DUMP | GENL_ADMIN_PERM,
    },
    GenlOperation {
        command: CMD_SET_TUNSRC,
        flags: DO | GENL_ADMIN_PERM,
    },
    GenlOperation {
        command: CMD_GET_TUNSRC,
        flags: DO | GENL_ADMIN_PERM,
    },
];

const ENOENT: i32 = 2;
const EPERM: i32 = 1;
const EINVAL: i32 = 22;
const EOPNOTSUPP: i32 = 95;

/// `genl_register_family(&seg6_genl_family)`.
pub(crate) fn ensure_registered() {
    let family = GenlFamily {
        id: FAMILY,
        name: "SEG6",
        version: 1,
        max_attr: ATTR_MAX as u32,
        operations: OPERATIONS,
        groups: &[],
        handler: |_, _, _| Err(EOPNOTSUPP),
    };
    if register_family(family) {
        let _ = register_context_handler(FAMILY, handle);
        let _ = register_dump_handler(FAMILY, CMD_DUMPHMAC, dump_keys);
    }
}

pub(crate) fn push(out: &mut Vec<u8>, kind: u16, value: &[u8]) {
    out.extend_from_slice(&(4 + value.len() as u16).to_ne_bytes());
    out.extend_from_slice(&kind.to_ne_bytes());
    out.extend_from_slice(value);
    out.resize(out.len().next_multiple_of(4), 0);
}

fn handle(
    command: u8,
    attrs: &[u8],
    _dump: bool,
    context: RequestContext<'_>,
) -> Result<Vec<GenlReply>, i32> {
    if !context.capable {
        return Err(EPERM);
    }
    let net_ns_id = context.net_ns_id;
    let attrs = parse(attrs, &POLICY)?;
    match command {
        CMD_SETHMAC => set_key(net_ns_id, &attrs).map(|()| Vec::new()),
        CMD_SET_TUNSRC => {
            let source = attrs[usize::from(ATTR_DST)].ok_or(EINVAL)?;
            let source = <[u8; 16]>::try_from(source).map_err(|_| EINVAL)?;
            *TUNNEL_SOURCE.of_mut(net_ns_id).lock() = TunnelSource(source);
            Ok(Vec::new())
        }
        CMD_GET_TUNSRC => {
            let source = *TUNNEL_SOURCE.of(net_ns_id).lock();
            let mut attrs = Vec::new();
            push(&mut attrs, ATTR_DST, &source.0);
            Ok(alloc::vec![GenlReply { command, attrs }])
        }
        _ => Err(EOPNOTSUPP),
    }
}

/// `seg6_genl_sethmac`: a key takes the place of the one with its number, and one without
/// a secret takes that away.
fn set_key(net_ns_id: u64, attrs: &[Option<&[u8]>; ATTR_MAX + 1]) -> Result<(), i32> {
    let attr = |kind: u16| attrs[usize::from(kind)];
    let id = get_u32(attr(ATTR_HMACKEYID).ok_or(EINVAL)?);
    let len = get_u8(attr(ATTR_SECRETLEN).ok_or(EINVAL)?);
    let algorithm = get_u8(attr(ATTR_ALGID).ok_or(EINVAL)?);
    if id == 0 || usize::from(len) > SECRET_LEN {
        return Err(EINVAL);
    }
    if len == 0 {
        let gone = HMAC_KEYS.of(net_ns_id).lock().remove(&id);
        return gone.map(|_| ()).ok_or(ENOENT);
    }
    let secret = attr(ATTR_SECRET).and_then(|secret| secret.get(..usize::from(len)));
    let secret = secret.ok_or(EINVAL)?;
    let mut key = HmacKey {
        secret: [0; SECRET_LEN],
        len,
        algorithm,
    };
    key.secret[..secret.len()].copy_from_slice(secret);
    let keys = HMAC_KEYS.of_mut(net_ns_id);
    let mut keys = keys.lock();
    keys.remove(&id);
    if HmacKey::name(algorithm).is_none() {
        return Err(EINVAL);
    }
    keys.insert(id, key);
    Ok(())
}

/// `seg6_genl_dumphmac`: `cb.args[0]` is the number of the last key that was listed.
fn dump_keys(
    command: u8,
    _attrs: &[u8],
    skb: &mut DumpSkb<'_>,
    cb: &mut NetlinkCallback,
    context: RequestContext<'_>,
) -> Result<(), i32> {
    loop {
        let last = u32::try_from(cb.args[0]).unwrap_or(u32::MAX);
        let next = {
            let keys = HMAC_KEYS.of(context.net_ns_id);
            let keys = keys.lock();
            let mut behind = keys.range((Bound::Excluded(last), Bound::Unbounded));
            behind.next().map(|(id, key)| (*id, *key))
        };
        let Some((id, key)) = next else {
            return Ok(());
        };
        let mut attrs = Vec::new();
        push(&mut attrs, ATTR_HMACKEYID, &id.to_ne_bytes());
        push(&mut attrs, ATTR_SECRETLEN, &[key.len]);
        push(&mut attrs, ATTR_SECRET, key.secret());
        push(&mut attrs, ATTR_ALGID, &[key.algorithm]);
        if !skb.put(cb, &GenlReply { command, attrs }, false) {
            return Ok(());
        }
        cb.args[0] = u64::from(id);
    }
}
