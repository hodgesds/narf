// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux sources for portions of this file:
// - net/key/af_key.c (GPL-2.0-or-later)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.3-rc4/net/key/af_key.c
//   Original authors: Maxim Giryaev, David S. Miller, Alexey Kuznetsov, Kunihiro Ishiguro, Kazunori MIYAZAWA / USAGI Project, Derek Atkins
//   (`parse_ipsecrequests` / `parse_ipsecrequest`, `parse_sockaddr_pair`,
//   `gen_reqid` / `check_reqid` and `pfkey_compile_policy`)
// Modified for NARF. Attribution updated 2026-12-16.
// License texts are in the repository LICENSES directory.

//! KAME policies: a `sadb_x_policy` followed by `sadb_x_ipsecrequest`s,
//! each one template (protocol, mode, level, reqid and, in tunnel mode,
//! the tunnel's endpoints). `SADB_X_SPDADD` carries one as an extension;
//! `setsockopt(IP_IPSEC_POLICY / IPV6_IPSEC_POLICY)` takes one as its
//! value ([`compile_policy`], the PF_KEY key manager's
//! `compile_policy`).
//!
//! KAME has no way to restrict a template's algorithms: every template
//! takes any (`allalgs`), and its algorithm masks stay empty, so an
//! ACQUIRE for one proposes nothing, as on Linux.

use alloc::collections::BTreeSet;
use alloc::sync::Arc;
use alloc::vec::Vec;

use narf_lib::sync::SharedRegistryLock;

use super::msg::{mode_to_xfrm, sockaddr_extract, sockaddr_len, verify_sec_ctx_len};
use super::uapi::*;
use super::{EINVAL, ELOOP, ENOBUFS, EOPNOTSUPP};
use crate::xfrm::policy::{XfrmPolicy, XfrmTmpl};
use crate::xfrm::sock::{IPV6_IPSEC_POLICY, IP_IPSEC_POLICY};
use crate::xfrm::uapi::{
    rd_u16, rd_u32, Mark, UserpolicyInfo, XAddr, XfrmId, AF_INET, AF_INET6, IPPROTO_AH,
    IPPROTO_COMP, IPPROTO_DSTOPTS, IPPROTO_ESP, IPPROTO_ROUTING, XFRM_MAX_DEPTH, XFRM_MODE_BEET,
    XFRM_MODE_TUNNEL, XFRM_POLICY_ALLOW, XFRM_POLICY_BLOCK, XFRM_POLICY_TYPE_MAIN,
};

/// `gen_reqid`'s counter (one for every namespace, as on Linux).
static REQID: SharedRegistryLock<u32> = SharedRegistryLock::new(IPSEC_MANUAL_REQID_MAX);

/// `gen_reqid`: the next reqid above the manual range that no main-type
/// policy of the namespace (socket policies included) uses; 0 when every
/// one is taken.
fn gen_reqid(net_ns_id: u64) -> u32 {
    let mut used = BTreeSet::new();
    let pols = crate::xfrm::net(net_ns_id).policies();
    let socks = crate::xfrm::sock::socket_policies(net_ns_id);
    for (_, p) in pols.iter().chain(socks.iter()) {
        if p.ptype == XFRM_POLICY_TYPE_MAIN {
            used.extend(p.tmpls.iter().map(|t| t.reqid));
        }
    }
    let mut reqid = REQID.lock();
    let start = *reqid;
    loop {
        *reqid = reqid.wrapping_add(1);
        if *reqid == 0 {
            *reqid = IPSEC_MANUAL_REQID_MAX + 1;
        }
        if !used.contains(&*reqid) {
            return *reqid;
        }
        if *reqid == start {
            return 0;
        }
    }
}

/// `xfrm_id_proto_valid`.
fn proto_valid(proto: u8) -> bool {
    matches!(
        proto,
        IPPROTO_AH | IPPROTO_ESP | IPPROTO_COMP | IPPROTO_ROUTING | IPPROTO_DSTOPTS
    )
}

/// `parse_sockaddr_pair`: a tunnel's source and destination `sockaddr`s,
/// one family.
pub(super) fn parse_sockaddr_pair(sa: &[u8]) -> Result<(XAddr, XAddr, u16), i32> {
    if sa.len() < 2 {
        return Err(EINVAL);
    }
    let pair = (2 * sockaddr_len(rd_u16(sa, 0))).div_ceil(8) * 8;
    if sa.len() < pair {
        return Err(EINVAL);
    }
    let (af, saddr, _) = sockaddr_extract(sa);
    if af == 0 {
        return Err(EINVAL);
    }
    let (af2, daddr, _) = sockaddr_extract(&sa[sockaddr_len(af)..]);
    if af2 != af {
        return Err(EINVAL);
    }
    Ok((saddr, daddr, af))
}

/// `parse_ipsecrequest`: one template.
fn parse_request(
    net_ns_id: u64,
    rq: &[u8],
    xp_family: u16,
    pdir: u8,
    n: usize,
) -> Result<XfrmTmpl, i32> {
    if n >= XFRM_MAX_DEPTH {
        return Err(ELOOP);
    }
    if rq[4] == 0 {
        return Err(EINVAL);
    }
    // `sadb_x_ipsecrequest_proto` is 16 bits; the template keeps 8.
    let proto = rd_u16(rq, 2) as u8;
    if !proto_valid(proto) {
        return Err(EINVAL);
    }
    let mode = mode_to_xfrm(rq[4]).ok_or(EINVAL)?;
    let mut t = XfrmTmpl {
        id: XfrmId {
            daddr: [0; 16],
            spi: 0,
            proto,
        },
        encap_family: xp_family,
        saddr: [0; 16],
        reqid: 0,
        mode,
        share: 0,
        optional: 0,
        allalgs: true,
        aalgos: 0,
        ealgos: 0,
        calgos: 0,
    };
    match rq[5] {
        IPSEC_LEVEL_USE => {
            if (mode == XFRM_MODE_TUNNEL || mode == XFRM_MODE_BEET) && pdir == IPSEC_DIR_OUTBOUND {
                return Err(EINVAL);
            }
            t.optional = 1;
        }
        IPSEC_LEVEL_UNIQUE => {
            let mut reqid = rd_u32(rq, 8);
            if reqid > IPSEC_MANUAL_REQID_MAX {
                reqid = 0;
            }
            if reqid == 0 {
                reqid = gen_reqid(net_ns_id);
                if reqid == 0 {
                    return Err(ENOBUFS);
                }
            }
            t.reqid = reqid;
        }
        _ => {}
    }
    if mode == XFRM_MODE_TUNNEL {
        let (saddr, daddr, family) = parse_sockaddr_pair(&rq[SADB_X_IPSECREQUEST_LEN..])?;
        t.saddr = saddr;
        t.id.daddr = daddr;
        t.encap_family = family;
    }
    Ok(t)
}

/// `parse_ipsecrequests`: the templates of the policy `pol` (the whole
/// `sadb_x_policy`, `sadb_x_policy_len` words) with family `xp_family`
/// and KAME direction `pdir`.
pub fn parse_ipsecrequests(
    net_ns_id: u64,
    pol: &[u8],
    xp_family: u16,
    pdir: u8,
) -> Result<Vec<XfrmTmpl>, i32> {
    if pol.len() < SADB_X_POLICY_LEN {
        return Err(EINVAL);
    }
    let mut tmpls = Vec::new();
    let mut off = SADB_X_POLICY_LEN;
    while pol.len() - off >= SADB_X_IPSECREQUEST_LEN {
        let rq_len = usize::from(rd_u16(pol, off));
        if pol.len() - off < rq_len || rq_len < SADB_X_IPSECREQUEST_LEN {
            return Err(EINVAL);
        }
        let t = parse_request(
            net_ns_id,
            &pol[off..off + rq_len],
            xp_family,
            pdir,
            tmpls.len(),
        )?;
        tmpls.push(t);
        off += rq_len;
    }
    Ok(tmpls)
}

/// `pfkey_compile_policy`: the socket policy `setsockopt(IP_IPSEC_POLICY
/// / IPV6_IPSEC_POLICY)` sets on a socket of family `sk_family`, and its
/// xfrm direction (in or out). Another option of an IPv4 / IPv6 socket is
/// `-EOPNOTSUPP` (it is netlink's); another family `-EINVAL`.
pub fn compile_policy(
    net_ns_id: u64,
    sk_family: u16,
    optname: i32,
    data: &[u8],
) -> Result<(u8, Arc<XfrmPolicy>), i32> {
    match (sk_family, optname) {
        (AF_INET, IP_IPSEC_POLICY) | (AF_INET6, IPV6_IPSEC_POLICY) => {}
        (AF_INET | AF_INET6, _) => return Err(EOPNOTSUPP),
        _ => return Err(EINVAL),
    }
    if data.len() < SADB_X_POLICY_LEN {
        return Err(EINVAL);
    }
    let plen = usize::from(rd_u16(data, 0)) * 8;
    let ptype = rd_u16(data, 4);
    let pdir = data[6];
    if plen > data.len() || ptype > IPSEC_POLICY_BYPASS || pdir == 0 || pdir > IPSEC_DIR_OUTBOUND {
        return Err(EINVAL);
    }
    let tmpls = if ptype == IPSEC_POLICY_IPSEC {
        parse_ipsecrequests(net_ns_id, &data[..plen], sk_family, pdir)?
    } else {
        Vec::new()
    };
    // A security context may follow; NARF has no LSM to label with it,
    // but it must still be well formed.
    if data.len() >= plen + SADB_X_SEC_CTX_LEN {
        let ctx = &data[plen..];
        if data.len() < plen + usize::from(rd_u16(ctx, 0)) * 8 || !verify_sec_ctx_len(ctx) {
            return Err(EINVAL);
        }
    }
    let dir = pdir - 1;
    let info = UserpolicyInfo {
        dir,
        action: if ptype == IPSEC_POLICY_DISCARD {
            XFRM_POLICY_BLOCK
        } else {
            XFRM_POLICY_ALLOW
        },
        ..Default::default()
    };
    let mut pol = XfrmPolicy::new(&info, &[], XFRM_POLICY_TYPE_MAIN, Mark::default(), 0);
    let p = Arc::get_mut(&mut pol).ok_or(ENOBUFS)?;
    // `xp->family = sk->sk_family`; the selector stays empty (any flow of
    // the socket).
    p.family = sk_family;
    p.tmpls = tmpls;
    Ok((dir, pol))
}
