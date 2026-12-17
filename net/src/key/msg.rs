// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux sources for portions of this file:
// - net/key/af_key.c (GPL-2.0-or-later)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.3-rc4/net/key/af_key.c
//   Original authors: Maxim Giryaev, David S. Miller, Alexey Kuznetsov, Kunihiro Ishiguro, Kazunori MIYAZAWA / USAGI Project, Derek Atkins
//   (`pfkey_get_base_msg`, `parse_exthdrs` with `verify_address_len` /
//   `verify_key_len` / `verify_sec_ctx_len`, `pfkey_sockaddr_fill`,
//   `__pfkey_xfrm_state2msg`, `pfkey_xfrm_policy2msg`, and
//   `pfkey_send_migrate` with `set_sadb_kmaddress` / `set_ipsecrequest`)
// Modified for NARF. Attribution updated 2026-12-16.
// License texts are in the repository LICENSES directory.

//! PF_KEY messages: validating what user space sends (the base header,
//! then every extension header, failing closed on any length the message
//! does not back), and building the SA and policy messages the kernel
//! sends back.

use alloc::vec::Vec;

use super::algs::{self, Kind};
use super::uapi::*;
use super::{EINVAL, EMSGSIZE};
use crate::xfrm::policy::{XfrmPolicy, XfrmTmpl};
use crate::xfrm::selector::addr_equal;
use crate::xfrm::state::{XfrmState, KM_ACQ, KM_VALID};
use crate::xfrm::uapi::{
    rd_be16, rd_u16, rd_u32, wr_be16, wr_be32, wr_u16, wr_u32, wr_u64, Selector, UserKmaddress,
    UserMigrate, XAddr, AF_INET, AF_INET6, IPPROTO_AH, IPPROTO_COMP, IPPROTO_ESP, IPSEC_PROTO_ANY,
    XFRM_INF, XFRM_MAX_DEPTH, XFRM_MODE_BEET, XFRM_MODE_TRANSPORT, XFRM_MODE_TUNNEL,
    XFRM_POLICY_ALLOW, XFRM_STATE_DECAP_DSCP, XFRM_STATE_NOECN, XFRM_STATE_NOPMTUDISC,
};

/// `struct sadb_msg`.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct Hdr {
    pub version: u8,
    pub ty: u8,
    pub errno: u8,
    pub satype: u8,
    /// In 64-bit words.
    pub len: u16,
    pub reserved: u16,
    pub seq: u32,
    pub pid: u32,
}

impl Hdr {
    pub fn parse(b: &[u8]) -> Self {
        Self {
            version: b[0],
            ty: b[1],
            errno: b[2],
            satype: b[3],
            len: rd_u16(b, 4),
            reserved: rd_u16(b, 6),
            seq: rd_u32(b, 8),
            pid: rd_u32(b, 12),
        }
    }

    pub fn write(&self, b: &mut [u8]) {
        b[0] = self.version;
        b[1] = self.ty;
        b[2] = self.errno;
        b[3] = self.satype;
        wr_u16(b, 4, self.len);
        wr_u16(b, 6, self.reserved);
        wr_u32(b, 8, self.seq);
        wr_u32(b, 12, self.pid);
    }

    pub fn to_bytes(&self) -> [u8; SADB_MSG_LEN] {
        let mut b = [0u8; SADB_MSG_LEN];
        self.write(&mut b);
        b
    }
}

/// `pfkey_get_base_msg`: the header of a message user space sent, or
/// the errno `sendmsg` returns without an error reply.
pub fn get_base_msg(data: &[u8]) -> Result<Hdr, i32> {
    if data.len() < SADB_MSG_LEN {
        return Err(EMSGSIZE);
    }
    let h = Hdr::parse(data);
    if h.version != PF_KEY_V2 || h.reserved != 0 || h.ty == SADB_RESERVED || h.ty > SADB_MAX {
        return Err(EINVAL);
    }
    if usize::from(h.len) != data.len() / 8 || usize::from(h.len) < SADB_MSG_LEN / 8 {
        return Err(EMSGSIZE);
    }
    Ok(h)
}

/// The extension headers of one message, by type (`ext_hdrs`). Each is
/// exactly `sadb_ext_len * 8` bytes of the message.
#[derive(Debug, Default)]
pub struct Exts<'a> {
    slots: [Option<&'a [u8]>; SADB_EXT_MAX as usize],
}

impl<'a> Exts<'a> {
    pub fn get(&self, ty: u16) -> Option<&'a [u8]> {
        let i = usize::from(ty).checked_sub(1)?;
        self.slots.get(i).copied().flatten()
    }
    pub fn has(&self, ty: u16) -> bool {
        self.get(ty).is_some()
    }
}

/// `verify_address_len`: a `struct sadb_address` whose `sockaddr` is
/// exactly an IPv4 or IPv6 one, with a prefix that fits it.
fn verify_address_len(p: &[u8]) -> bool {
    let len = usize::from(rd_u16(p, 0));
    // DIV_ROUND_UP(sizeof(sadb_address) + offsetofend(sa_family), 8).
    if len < (SADB_ADDRESS_LEN + 2).div_ceil(8) || p.len() < SADB_ADDRESS_LEN + 2 {
        return false;
    }
    let prefixlen = p[5];
    match rd_u16(p, 8) {
        AF_INET => len == (SADB_ADDRESS_LEN + SOCKADDR_IN_LEN).div_ceil(8) && prefixlen <= 32,
        AF_INET6 => len == (SADB_ADDRESS_LEN + SOCKADDR_IN6_LEN).div_ceil(8) && prefixlen <= 128,
        _ => false,
    }
}

/// `sadb_key_len` / `verify_key_len`: the key bits fit the extension.
fn verify_key_len(p: &[u8]) -> bool {
    let key_bytes = usize::from(rd_u16(p, 4)).div_ceil(8);
    (SADB_KEY_LEN + key_bytes).div_ceil(8) <= usize::from(rd_u16(p, 0))
}

/// `verify_sec_ctx_len`: a context of at most a page that exactly fills
/// its extension.
pub fn verify_sec_ctx_len(p: &[u8]) -> bool {
    let ctx_len = usize::from(rd_u16(p, 6));
    if ctx_len > 4096 {
        return false;
    }
    usize::from(rd_u16(p, 0)) == (SADB_X_SEC_CTX_LEN + ctx_len).div_ceil(8)
}

/// `parse_exthdrs`: split `msg` (header included) into its extensions.
/// Types above `SADB_EXT_MAX` are skipped; a duplicate, a short or
/// overlong one, or one that fails its own check is `-EINVAL`.
pub fn parse_exthdrs(msg: &[u8]) -> Result<Exts<'_>, i32> {
    let mut exts = Exts::default();
    let mut off = SADB_MSG_LEN;
    while off < msg.len() {
        let left = msg.len() - off;
        if left < SADB_EXT_HDR_LEN {
            return Err(EINVAL);
        }
        let ext_len = usize::from(rd_u16(msg, off)) * 8;
        let ty = rd_u16(msg, off + 2);
        if ext_len < 8 || ext_len > left || ty == SADB_EXT_RESERVED {
            return Err(EINVAL);
        }
        let p = &msg[off..off + ext_len];
        if ty <= SADB_EXT_MAX {
            if ext_len < SADB_EXT_MIN_LEN[usize::from(ty)] {
                return Err(EINVAL);
            }
            let slot = &mut exts.slots[usize::from(ty) - 1];
            if slot.is_some() {
                return Err(EINVAL);
            }
            let ok = match ty {
                SADB_EXT_ADDRESS_SRC
                | SADB_EXT_ADDRESS_DST
                | SADB_EXT_ADDRESS_PROXY
                | SADB_X_EXT_NAT_T_OA => verify_address_len(p),
                SADB_X_EXT_SEC_CTX => verify_sec_ctx_len(p),
                SADB_EXT_KEY_AUTH | SADB_EXT_KEY_ENCRYPT => verify_key_len(p),
                _ => true,
            };
            if !ok {
                return Err(EINVAL);
            }
            *slot = Some(p);
        }
        off += ext_len;
    }
    Ok(exts)
}

/// `pfkey_satype2proto`: 0 for an SA type PF_KEY does not key.
pub fn satype2proto(satype: u8) -> u8 {
    match satype {
        SADB_SATYPE_UNSPEC => IPSEC_PROTO_ANY,
        SADB_SATYPE_AH => IPPROTO_AH,
        SADB_SATYPE_ESP => IPPROTO_ESP,
        SADB_X_SATYPE_IPCOMP => IPPROTO_COMP,
        _ => 0,
    }
}

/// `pfkey_proto2satype`.
pub fn proto2satype(proto: u8) -> u8 {
    match proto {
        IPPROTO_AH => SADB_SATYPE_AH,
        IPPROTO_ESP => SADB_SATYPE_ESP,
        IPPROTO_COMP => SADB_X_SATYPE_IPCOMP,
        _ => 0,
    }
}

/// `pfkey_proto_to_xfrm` / `pfkey_proto_from_xfrm`: "any upper-layer
/// protocol" is 255 in PF_KEY and 0 in a selector.
pub fn proto_to_xfrm(proto: u8) -> u8 {
    if proto == IPSEC_PROTO_ANY {
        0
    } else {
        proto
    }
}
pub fn proto_from_xfrm(proto: u8) -> u8 {
    if proto == 0 {
        IPSEC_PROTO_ANY
    } else {
        proto
    }
}

/// `pfkey_mode_to_xfrm`.
pub fn mode_to_xfrm(mode: u8) -> Option<u8> {
    match mode {
        IPSEC_MODE_ANY | IPSEC_MODE_TRANSPORT => Some(XFRM_MODE_TRANSPORT),
        IPSEC_MODE_TUNNEL => Some(XFRM_MODE_TUNNEL),
        IPSEC_MODE_BEET => Some(XFRM_MODE_BEET),
        _ => None,
    }
}

/// `pfkey_mode_from_xfrm`.
pub fn mode_from_xfrm(mode: u8) -> Option<u8> {
    match mode {
        XFRM_MODE_TRANSPORT => Some(IPSEC_MODE_TRANSPORT),
        XFRM_MODE_TUNNEL => Some(IPSEC_MODE_TUNNEL),
        XFRM_MODE_BEET => Some(IPSEC_MODE_BEET),
        _ => None,
    }
}

/// `pfkey_sockaddr_len`.
pub fn sockaddr_len(family: u16) -> usize {
    match family {
        AF_INET => SOCKADDR_IN_LEN,
        AF_INET6 => SOCKADDR_IN6_LEN,
        _ => 0,
    }
}

/// `pfkey_sockaddr_size`: the length padded to 8.
pub fn sockaddr_size(family: u16) -> usize {
    sockaddr_len(family).div_ceil(8) * 8
}

/// `pfkey_sockaddr_extract` of the `sockaddr` at `sa`: its family (0
/// when not IPv4 / IPv6, or when `sa` is too short), address and port.
pub fn sockaddr_extract(sa: &[u8]) -> (u16, XAddr, u16) {
    let mut a = [0u8; 16];
    if sa.len() < 2 {
        return (0, a, 0);
    }
    match rd_u16(sa, 0) {
        AF_INET if sa.len() >= 8 => {
            a[..4].copy_from_slice(&sa[4..8]);
            (AF_INET, a, rd_be16(sa, 2))
        }
        AF_INET6 if sa.len() >= 24 => {
            a.copy_from_slice(&sa[8..24]);
            (AF_INET6, a, rd_be16(sa, 2))
        }
        _ => (0, a, 0),
    }
}

/// An address extension (`struct sadb_address` + `sockaddr`).
#[derive(Copy, Clone, Debug, Default)]
pub struct SadbAddr {
    pub family: u16,
    pub addr: XAddr,
    /// Host order.
    pub port: u16,
    pub proto: u8,
    pub prefixlen: u8,
}

/// Read an address extension that `parse_exthdrs` verified.
pub fn sadb_addr(ext: &[u8]) -> SadbAddr {
    let (family, addr, port) = sockaddr_extract(&ext[SADB_ADDRESS_LEN..]);
    SadbAddr {
        family,
        addr,
        port,
        proto: ext[4],
        prefixlen: ext[5],
    }
}

/// `present_and_same_family`: both address extensions are there, IPv4
/// or IPv6, and of one family.
pub fn present_and_same_family(src: Option<&[u8]>, dst: Option<&[u8]>) -> bool {
    let (Some(s), Some(d)) = (src, dst) else {
        return false;
    };
    let (sf, df) = (rd_u16(s, 8), rd_u16(d, 8));
    sf == df && (sf == AF_INET || sf == AF_INET6)
}

// ── building messages ────────────────────────────────────────────────

/// Start a message: a zero `sadb_msg` the caller fills.
pub fn begin() -> Vec<u8> {
    alloc::vec![0u8; SADB_MSG_LEN]
}

/// Set `sadb_msg_len` from the bytes written.
pub fn finish(v: &mut [u8]) {
    let words = (v.len() / 8) as u16;
    wr_u16(v, 4, words);
}

/// Fill a built message's header. `sadb_msg_len` is kept, and so is
/// `sadb_msg_reserved`: 0 in an SA message, the reference count in a
/// policy one.
pub fn set_hdr(v: &mut [u8], version: u8, ty: u8, satype: u8, seq: u32, pid: u32) {
    v[0] = version;
    v[1] = ty;
    v[2] = 0;
    v[3] = satype;
    wr_u32(v, 8, seq);
    wr_u32(v, 12, pid);
}

fn ext(v: &mut Vec<u8>, len: usize, ty: u16) -> usize {
    let at = v.len();
    v.resize(at + len, 0);
    wr_u16(v, at, (len / 8) as u16);
    wr_u16(v, at + 2, ty);
    at
}

/// `pfkey_sockaddr_fill` at `b` (zeroed by the caller): the prefix
/// length of a host address of `family`, 0 for another family.
pub fn sockaddr_fill(b: &mut [u8], addr: &XAddr, port: u16, family: u16) -> u8 {
    match family {
        AF_INET => {
            wr_u16(b, 0, AF_INET);
            wr_be16(b, 2, port);
            b[4..8].copy_from_slice(&addr[..4]);
            32
        }
        AF_INET6 => {
            wr_u16(b, 0, AF_INET6);
            wr_be16(b, 2, port);
            b[8..24].copy_from_slice(addr);
            128
        }
        _ => 0,
    }
}

/// An address extension for `family`; `prefixlen` `None` takes the
/// host length `pfkey_sockaddr_fill` returns.
pub fn put_address(
    v: &mut Vec<u8>,
    ty: u16,
    proto: u8,
    prefixlen: Option<u8>,
    addr: &XAddr,
    port: u16,
    family: u16,
) {
    let at = ext(v, SADB_ADDRESS_LEN + sockaddr_size(family), ty);
    v[at + 4] = proto;
    let host = sockaddr_fill(&mut v[at + SADB_ADDRESS_LEN..], addr, port, family);
    v[at + 5] = prefixlen.unwrap_or(host);
}

/// `_X2KEY`: "no limit" is 0 in PF_KEY.
fn x2key(x: u64) -> u64 {
    if x == XFRM_INF {
        0
    } else {
        x
    }
}

/// `_KEY2X`.
pub fn key2x(x: u64) -> u64 {
    if x == 0 {
        XFRM_INF
    } else {
        x
    }
}

/// A `struct sadb_lifetime`.
pub fn put_lifetime(v: &mut Vec<u8>, ty: u16, allocations: u64, bytes: u64, add: u64, use_: u64) {
    let at = ext(v, SADB_LIFETIME_LEN, ty);
    wr_u32(v, at + 4, allocations as u32);
    wr_u64(v, at + 8, bytes);
    wr_u64(v, at + 16, add);
    wr_u64(v, at + 24, use_);
}

fn put_key(v: &mut Vec<u8>, ty: u16, bits: u32, key: &[u8]) {
    let n = (bits as usize).div_ceil(8).min(key.len());
    let at = ext(v, SADB_KEY_LEN + n.div_ceil(8) * 8, ty);
    wr_u16(v, at + 4, bits as u16);
    v[at + SADB_KEY_LEN..at + SADB_KEY_LEN + n].copy_from_slice(&key[..n]);
}

/// `__pfkey_xfrm_state2msg`: the SA as `SA`, lifetimes (hard when `hsc &
/// 2`, soft when `hsc & 1`, current), addresses, proxy, keys when
/// `add_keys`, `SA2` and NAT-T. The header is left for the caller.
pub fn state_msg(x: &XfrmState, add_keys: bool, hsc: u8) -> Result<Vec<u8>, i32> {
    let family = x.family;
    if sockaddr_size(family) == 0 {
        return Err(EINVAL);
    }
    let mode = mode_from_xfrm(x.mode).ok_or(EINVAL)?;
    let (sel, lft, cur, encap) = {
        let d = x.dynm.lock();
        (d.sel, d.lft, d.curlft, d.encap)
    };
    let mut v = begin();
    // SA.
    let at = ext(&mut v, SADB_SA_LEN, SADB_EXT_SA);
    wr_be32(&mut v, at + 4, x.spi());
    v[at + 8] = x.replay_window;
    v[at + 9] = match x.km_state() {
        KM_VALID if x.dying() => SADB_SASTATE_DYING,
        KM_VALID => SADB_SASTATE_MATURE,
        KM_ACQ => SADB_SASTATE_LARVAL,
        _ => SADB_SASTATE_DEAD,
    };
    v[at + 10] = x
        .auth
        .as_ref()
        .map_or(0, |a| algs::id_of(Kind::Auth, &a.name));
    v[at + 11] = match (&x.crypt, &x.comp) {
        (_, Some(c)) => algs::id_of(Kind::Comp, &c.name),
        (Some(e), None) => algs::id_of(Kind::Crypt, &e.name),
        (None, None) => 0,
    };
    let mut flags = 0u32;
    if x.flags & XFRM_STATE_NOECN != 0 {
        flags |= SADB_SAFLAGS_NOECN;
    }
    if x.flags & XFRM_STATE_DECAP_DSCP != 0 {
        flags |= SADB_SAFLAGS_DECAP_DSCP;
    }
    if x.flags & XFRM_STATE_NOPMTUDISC != 0 {
        flags |= SADB_SAFLAGS_NOPMTUDISC;
    }
    wr_u32(&mut v, at + 12, flags);
    if hsc & 2 != 0 {
        put_lifetime(
            &mut v,
            SADB_EXT_LIFETIME_HARD,
            x2key(lft.hard_packet_limit),
            x2key(lft.hard_byte_limit),
            lft.hard_add_expires_seconds,
            lft.hard_use_expires_seconds,
        );
    }
    if hsc & 1 != 0 {
        put_lifetime(
            &mut v,
            SADB_EXT_LIFETIME_SOFT,
            x2key(lft.soft_packet_limit),
            x2key(lft.soft_byte_limit),
            lft.soft_add_expires_seconds,
            lft.soft_use_expires_seconds,
        );
    }
    put_lifetime(
        &mut v,
        SADB_EXT_LIFETIME_CURRENT,
        cur.packets,
        cur.bytes,
        cur.add_time,
        cur.use_time,
    );
    put_address(&mut v, SADB_EXT_ADDRESS_SRC, 0, None, &x.saddr, 0, family);
    put_address(&mut v, SADB_EXT_ADDRESS_DST, 0, None, &x.daddr, 0, family);
    if !addr_equal(&sel.saddr, &x.saddr, family) {
        put_address(
            &mut v,
            SADB_EXT_ADDRESS_PROXY,
            proto_from_xfrm(sel.proto),
            Some(sel.prefixlen_s),
            &sel.saddr,
            sel.sport,
            family,
        );
    }
    if add_keys {
        if let Some(a) = x.auth.as_ref().filter(|a| a.key_bits != 0) {
            put_key(&mut v, SADB_EXT_KEY_AUTH, a.key_bits, &a.key);
        }
        if let Some(e) = x.crypt.as_ref().filter(|e| e.key_bits != 0) {
            put_key(&mut v, SADB_EXT_KEY_ENCRYPT, e.key_bits, &e.key);
        }
    }
    let at = ext(&mut v, SADB_X_SA2_LEN, SADB_X_EXT_SA2);
    v[at + 4] = mode;
    wr_u32(&mut v, at + 12, x.reqid);
    if let Some(e) = encap.filter(|e| e.encap_type != 0) {
        let at = ext(&mut v, SADB_X_NAT_T_TYPE_LEN, SADB_X_EXT_NAT_T_TYPE);
        v[at + 4] = e.encap_type as u8;
        let at = ext(&mut v, SADB_X_NAT_T_PORT_LEN, SADB_X_EXT_NAT_T_SPORT);
        wr_be16(&mut v, at + 4, e.sport);
        let at = ext(&mut v, SADB_X_NAT_T_PORT_LEN, SADB_X_EXT_NAT_T_DPORT);
        wr_be16(&mut v, at + 4, e.dport);
    }
    finish(&mut v);
    Ok(v)
}

/// `pfkey_xfrm_policy2msg`: the selector as source and destination
/// addresses, the lifetimes, the policy (`dir` is the xfrm direction)
/// and one `sadb_x_ipsecrequest` per template. The header is left for
/// the caller, except `sadb_msg_reserved`, which carries the policy's
/// reference count `refs` as on Linux.
pub fn policy_msg(pol: &XfrmPolicy, dir: u8, refs: u16) -> Result<Vec<u8>, i32> {
    let family = pol.family;
    if sockaddr_size(family) == 0 {
        return Err(EINVAL);
    }
    let sel = &pol.sel;
    let mut v = begin();
    let proto = proto_from_xfrm(sel.proto);
    put_address(
        &mut v,
        SADB_EXT_ADDRESS_SRC,
        proto,
        Some(sel.prefixlen_s),
        &sel.saddr,
        sel.sport,
        family,
    );
    put_address(
        &mut v,
        SADB_EXT_ADDRESS_DST,
        proto,
        Some(sel.prefixlen_d),
        &sel.daddr,
        sel.dport,
        family,
    );
    let lft = &pol.lft;
    put_lifetime(
        &mut v,
        SADB_EXT_LIFETIME_HARD,
        x2key(lft.hard_packet_limit),
        x2key(lft.hard_byte_limit),
        lft.hard_add_expires_seconds,
        lft.hard_use_expires_seconds,
    );
    put_lifetime(
        &mut v,
        SADB_EXT_LIFETIME_SOFT,
        x2key(lft.soft_packet_limit),
        x2key(lft.soft_byte_limit),
        lft.soft_add_expires_seconds,
        lft.soft_use_expires_seconds,
    );
    let cur = pol.dynm.lock().curlft;
    put_lifetime(
        &mut v,
        SADB_EXT_LIFETIME_CURRENT,
        cur.packets,
        cur.bytes,
        cur.add_time,
        cur.use_time,
    );
    let pat = ext(&mut v, SADB_X_POLICY_LEN, SADB_X_EXT_POLICY);
    let ty = if pol.action != XFRM_POLICY_ALLOW {
        IPSEC_POLICY_DISCARD
    } else if pol.tmpls.is_empty() {
        IPSEC_POLICY_NONE
    } else {
        IPSEC_POLICY_IPSEC
    };
    wr_u16(&mut v, pat + 4, ty);
    v[pat + 6] = dir + 1;
    wr_u32(&mut v, pat + 8, pol.index());
    wr_u32(&mut v, pat + 12, pol.priority);
    for t in &pol.tmpls {
        let tunnel = t.mode == XFRM_MODE_TUNNEL;
        let socklen = sockaddr_len(t.encap_family);
        let size = SADB_X_IPSECREQUEST_LEN + if tunnel { 2 * socklen } else { 0 };
        let at = v.len();
        v.resize(at + size, 0);
        wr_u16(&mut v, at, size as u16);
        wr_u16(&mut v, at + 2, u16::from(t.id.proto));
        v[at + 4] = mode_from_xfrm(t.mode).ok_or(EINVAL)?;
        v[at + 5] = if t.optional != 0 {
            IPSEC_LEVEL_USE
        } else if t.reqid != 0 {
            IPSEC_LEVEL_UNIQUE
        } else {
            IPSEC_LEVEL_REQUIRE
        };
        wr_u32(&mut v, at + 8, t.reqid);
        if tunnel {
            let sa = at + SADB_X_IPSECREQUEST_LEN;
            sockaddr_fill(&mut v[sa..], &t.saddr, 0, t.encap_family);
            sockaddr_fill(&mut v[sa + socklen..], &t.id.daddr, 0, t.encap_family);
        }
        let plen = rd_u16(&v, pat) + (size / 8) as u16;
        wr_u16(&mut v, pat, plen);
    }
    if v.len() % 8 != 0 {
        // An IPv4 tunnel request pairs two 16-byte sockaddrs and an IPv6
        // one two 28-byte ones: always whole words.
        return Err(EINVAL);
    }
    finish(&mut v);
    wr_u16(&mut v, 6, refs);
    Ok(v)
}

/// A policy's reference count for `sadb_msg_reserved`.
pub fn refs(pol: &alloc::sync::Arc<XfrmPolicy>) -> u16 {
    alloc::sync::Arc::strong_count(pol).min(usize::from(u16::MAX)) as u16
}

/// One `struct sadb_comb` (`dump_ah_combs` / `dump_esp_combs`): the
/// algorithms and the lifetimes Linux proposes (8 h hard / 7 h soft use,
/// 24 h hard / 20 h soft from creation).
fn put_comb(v: &mut Vec<u8>, a: &algs::PfkeyAlg, e: Option<&algs::PfkeyAlg>) {
    let at = v.len();
    v.resize(at + SADB_COMB_LEN, 0);
    v[at] = a.id;
    wr_u16(v, at + 4, a.minbits);
    wr_u16(v, at + 6, a.maxbits);
    if let Some(e) = e {
        v[at + 1] = e.id;
        wr_u16(v, at + 8, e.minbits);
        wr_u16(v, at + 10, e.maxbits);
    }
    wr_u64(v, at + 40, 20 * 60 * 60);
    wr_u64(v, at + 48, 24 * 60 * 60);
    wr_u64(v, at + 56, 7 * 60 * 60);
    wr_u64(v, at + 64, 8 * 60 * 60);
}

/// `aalg_tmpl_set` / `ealg_tmpl_set`: the template allows the id.
fn tmpl_allows(bits: u32, id: u8) -> bool {
    id < 32 && (bits >> id) & 1 != 0
}

/// `pfkey_send_acquire`'s message: the larval SA's addresses, the policy
/// (outbound, its index and priority) and, for AH and ESP, a proposal of
/// every available algorithm (pair) the template allows.
pub fn acquire_msg(x: &XfrmState, t: &XfrmTmpl, pol: &XfrmPolicy) -> Result<Vec<u8>, i32> {
    let family = x.family;
    if sockaddr_size(family) == 0 {
        return Err(EINVAL);
    }
    let mut v = begin();
    put_address(&mut v, SADB_EXT_ADDRESS_SRC, 0, None, &x.saddr, 0, family);
    put_address(&mut v, SADB_EXT_ADDRESS_DST, 0, None, &x.daddr, 0, family);
    let at = ext(&mut v, SADB_X_POLICY_LEN, SADB_X_EXT_POLICY);
    wr_u16(&mut v, at + 4, IPSEC_POLICY_IPSEC);
    v[at + 6] = IPSEC_DIR_OUTBOUND;
    wr_u32(&mut v, at + 8, pol.index());
    wr_u32(&mut v, at + 12, pol.priority);
    if x.proto == IPPROTO_AH || x.proto == IPPROTO_ESP {
        let p = ext(&mut v, SADB_PROP_LEN, SADB_EXT_PROPOSAL);
        v[p + 4] = 32;
        let usable = |r: &&algs::PfkeyAlg, bits: u32| {
            r.supported && tmpl_allows(bits, r.id) && algs::available(r)
        };
        if x.proto == IPPROTO_AH {
            for a in algs::AALGS.iter().filter(|r| usable(r, t.aalgos)) {
                put_comb(&mut v, a, None);
            }
        } else {
            for e in algs::EALGS.iter().filter(|r| usable(r, t.ealgos)) {
                for a in algs::AALGS[1..].iter().filter(|r| usable(r, t.aalgos)) {
                    put_comb(&mut v, a, Some(e));
                }
            }
        }
        let words = ((v.len() - p) / 8) as u16;
        wr_u16(&mut v, p, words);
    }
    finish(&mut v);
    set_hdr(
        &mut v,
        PF_KEY_V2,
        SADB_ACQUIRE,
        proto2satype(x.proto),
        x.km_seq,
        0,
    );
    Ok(v)
}

/// `pfkey_send_new_mapping`'s message: the SA's SPI, its old peer
/// address and port, and the new ones (`new_sport` host order).
pub fn new_mapping_msg(x: &XfrmState, new_addr: &XAddr, new_sport: u16) -> Result<Vec<u8>, i32> {
    let family = x.family;
    if sockaddr_size(family) == 0 || x.proto != IPPROTO_ESP {
        return Err(EINVAL);
    }
    let Some(encap) = x.dynm.lock().encap else {
        return Err(EINVAL);
    };
    let mut v = begin();
    let at = ext(&mut v, SADB_SA_LEN, SADB_EXT_SA);
    wr_be32(&mut v, at + 4, x.spi());
    put_address(&mut v, SADB_EXT_ADDRESS_SRC, 0, None, &x.saddr, 0, family);
    let at = ext(&mut v, SADB_X_NAT_T_PORT_LEN, SADB_X_EXT_NAT_T_SPORT);
    wr_be16(&mut v, at + 4, encap.sport);
    put_address(&mut v, SADB_EXT_ADDRESS_DST, 0, None, new_addr, 0, family);
    let at = ext(&mut v, SADB_X_NAT_T_PORT_LEN, SADB_X_EXT_NAT_T_DPORT);
    wr_be16(&mut v, at + 4, new_sport);
    finish(&mut v);
    set_hdr(
        &mut v,
        PF_KEY_V2,
        SADB_X_NAT_T_NEW_MAPPING,
        SADB_SATYPE_ESP,
        x.km_seq,
        0,
    );
    Ok(v)
}

/// `pfkey_sockaddr_pair_size`: two sockaddrs of `family`, 8-aligned (0
/// for an unknown family).
fn sockaddr_pair_size(family: u16) -> usize {
    (2 * sockaddr_len(family)).div_ceil(8) * 8
}

/// `set_ipsecrequest`: a request with its address pair (no ports).
fn put_ipsecrequest(
    v: &mut Vec<u8>,
    proto: u8,
    mode: u8,
    reqid: u32,
    family: u16,
    src: &XAddr,
    dst: &XAddr,
) -> Result<usize, i32> {
    let pair = sockaddr_pair_size(family);
    if pair == 0 {
        return Err(EINVAL);
    }
    let size = SADB_X_IPSECREQUEST_LEN + pair;
    let at = v.len();
    v.resize(at + size, 0);
    wr_u16(v, at, size as u16);
    wr_u16(v, at + 2, u16::from(proto));
    v[at + 4] = mode;
    v[at + 5] = if reqid != 0 {
        IPSEC_LEVEL_UNIQUE
    } else {
        IPSEC_LEVEL_REQUIRE
    };
    wr_u32(v, at + 8, reqid);
    let sa = at + SADB_X_IPSECREQUEST_LEN;
    sockaddr_fill(&mut v[sa..], src, 0, family);
    sockaddr_fill(&mut v[sa + sockaddr_len(family)..], dst, 0, family);
    Ok(size)
}

/// `pfkey_send_migrate`: SADB_X_MIGRATE for a move of the main policy
/// `sel` / `dir`: the key managers' addresses when given, the selector
/// (its protocol as is, no ports) and a policy extension with an old
/// and a new request per moved SA.
pub fn migrate_msg(
    sel: &Selector,
    dir: u8,
    m: &[UserMigrate],
    k: Option<&UserKmaddress>,
) -> Result<Vec<u8>, i32> {
    if m.is_empty() || m.len() > XFRM_MAX_DEPTH || sockaddr_size(sel.family) == 0 {
        return Err(EINVAL);
    }
    let mut v = begin();
    if let Some(k) = k {
        let pair = sockaddr_pair_size(k.family);
        if pair == 0 {
            return Err(EINVAL);
        }
        let at = ext(&mut v, SADB_X_KMADDRESS_LEN + pair, SADB_X_EXT_KMADDRESS);
        wr_u32(&mut v, at + 4, k.reserved);
        let sa = at + SADB_X_KMADDRESS_LEN;
        sockaddr_fill(&mut v[sa..], &k.local, 0, k.family);
        sockaddr_fill(
            &mut v[sa + sockaddr_len(k.family)..],
            &k.remote,
            0,
            k.family,
        );
    }
    for (ty, prefixlen, addr) in [
        (SADB_EXT_ADDRESS_SRC, sel.prefixlen_s, &sel.saddr),
        (SADB_EXT_ADDRESS_DST, sel.prefixlen_d, &sel.daddr),
    ] {
        put_address(&mut v, ty, sel.proto, Some(prefixlen), addr, 0, sel.family);
    }
    let pat = ext(&mut v, SADB_X_POLICY_LEN, SADB_X_EXT_POLICY);
    wr_u16(&mut v, pat + 4, IPSEC_POLICY_IPSEC);
    v[pat + 6] = dir.wrapping_add(1);
    let mut plen = SADB_X_POLICY_LEN;
    for mp in m {
        let mode = mode_from_xfrm(mp.mode).ok_or(EINVAL)?;
        for (family, src, dst) in [
            (mp.old_family, &mp.old_saddr, &mp.old_daddr),
            (mp.new_family, &mp.new_saddr, &mp.new_daddr),
        ] {
            plen += put_ipsecrequest(&mut v, mp.proto, mode, mp.reqid, family, src, dst)?;
        }
    }
    wr_u16(&mut v, pat, (plen / 8) as u16);
    finish(&mut v);
    set_hdr(
        &mut v,
        PF_KEY_V2,
        SADB_X_MIGRATE,
        proto2satype(m[0].proto),
        0,
        0,
    );
    Ok(v)
}

/// `compose_sadb_supported`: the request's header, then
/// `SADB_EXT_SUPPORTED_AUTH` and `SADB_EXT_SUPPORTED_ENCRYPT` listing every
/// available algorithm PF_KEY can name (each extension left out when it
/// would be empty).
pub fn supported_msg(orig: &Hdr) -> Vec<u8> {
    let mut v = alloc::vec::Vec::with_capacity(256);
    v.extend_from_slice(&Hdr { errno: 0, ..*orig }.to_bytes());
    for (ty, table) in [
        (SADB_EXT_SUPPORTED_AUTH, algs::AALGS),
        (SADB_EXT_SUPPORTED_ENCRYPT, algs::EALGS),
    ] {
        let list: Vec<&algs::PfkeyAlg> = table
            .iter()
            .filter(|r| r.supported && algs::available(r))
            .collect();
        if list.is_empty() {
            continue;
        }
        let at = ext(&mut v, SADB_SUPPORTED_LEN, ty);
        for r in &list {
            v.extend_from_slice(&algs::sadb_alg(r));
        }
        let words = ((v.len() - at) / 8) as u16;
        wr_u16(&mut v, at, words);
    }
    finish(&mut v);
    v
}
