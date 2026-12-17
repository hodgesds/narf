// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Related Linux source (v7.3-rc4): net/xfrm/xfrm_policy.c, net/xfrm/xfrm_user.c, include/uapi/linux/xfrm.h
// Linux kernel credits: see LICENSES.md.

//! Kernel tests (`net/ipsec`) for sub policies (`XFRM_POLICY_TYPE_SUB`).

use alloc::vec::Vec;

use narf_kernel_test::{kernel_test_in, TestResult};

use super::output::resolve_for_test;
use super::policy::{policy_check, SpEntry};
use super::selector::{flow4, flow6};
use super::state::*;
use super::tests::{
    add_sa, addr, alg, errno, in_ns, msg, policy_info, req, sa, state, udp4, udp6, A, A6, B, B6,
    NLM_F_ACK, NLM_F_DUMP, O1, O2,
};
use super::uapi::*;
use super::Mib;

macro_rules! check {
    ($c:expr, $m:literal) => {
        if !$c {
            return Err($m);
        }
    };
}

const KEY: &[u8] = &[
    0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, 0xfe, 0xdc, 0xba, 0x98, 0x76, 0x54, 0x32, 0x10,
    0xca, 0xfe, 0xba, 0xbe,
];
const T6A: [u8; 16] = [
    0x20, 0x01, 0x0d, 0xb8, 0, 0xff, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1,
];
const T6B: [u8; 16] = [
    0x20, 0x01, 0x0d, 0xb8, 0, 0xff, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2,
];

pub(super) fn ptype(t: u8) -> [u8; USERPOLICY_TYPE_LEN] {
    [t, 0, 0, 0, 0, 0]
}

/// A template for `proto` / `mode` between `src` and `dst`.
pub(super) fn tmpl(
    family: u16,
    proto: u8,
    mode: u8,
    src: &[u8],
    dst: &[u8],
    reqid: u32,
) -> UserTmpl {
    UserTmpl {
        id: XfrmId {
            daddr: addr(dst),
            spi: 0,
            proto,
        },
        family,
        saddr: addr(src),
        reqid,
        mode,
        aalgos: !0,
        ealgos: !0,
        calgos: !0,
        ..Default::default()
    }
}

pub(super) fn tmpls(t: &[UserTmpl]) -> Vec<u8> {
    let mut b = alloc::vec![0u8; USER_TMPL_LEN * t.len()];
    for (i, t) in t.iter().enumerate() {
        t.write(&mut b[i * USER_TMPL_LEN..]);
    }
    b
}

/// An IPv6 policy over every IPv6 flow.
fn policy6(dir: u8, prio: u32, action: u8) -> Vec<u8> {
    let p = UserpolicyInfo {
        sel: Selector {
            family: AF_INET6,
            ..Default::default()
        },
        lft: LifetimeCfg::default(),
        priority: prio,
        dir,
        action,
        ..Default::default()
    };
    let mut b = alloc::vec![0u8; USERPOLICY_INFO_LEN];
    p.write(&mut b);
    b
}

/// Add an ESP (AES-GCM) SA; `reqid` replaces the helper's 1.
#[allow(clippy::too_many_arguments)]
pub(super) fn esp_sa(
    ns: u64,
    family: u16,
    mode: u8,
    spi: u32,
    src: &[u8],
    dst: &[u8],
    reqid: u32,
) -> Result<alloc::sync::Arc<XfrmState>, &'static str> {
    let mut info = sa(IPPROTO_ESP, spi, mode, family, src, dst, 32, 0);
    info.reqid = reqid;
    let aead = alg("rfc4106(gcm(aes))", KEY, Some(128));
    check!(add_sa(ns, &info, &[(XFRMA_ALG_AEAD, &aead)]) == 0, "ESP SA");
    state(ns, &info).ok_or("ESP SA lookup")
}

/// The attributes of netlink message `m` after a payload of `hdr` bytes.
pub(super) fn attrs(m: &[u8], hdr: usize) -> Vec<(u16, Vec<u8>)> {
    let mut out = Vec::new();
    let mut at = 16 + hdr.div_ceil(4) * 4;
    while at + 4 <= m.len() {
        let len = usize::from(rd_u16(m, at));
        if len < 4 || at + len > m.len() {
            break;
        }
        out.push((rd_u16(m, at + 2), m[at + 4..at + len].to_vec()));
        at += len.div_ceil(4) * 4;
    }
    out
}

/// The multicasts of `group` captured in `ns`.
pub(super) fn captured(ns: u64, group: u32) -> Vec<Vec<u8>> {
    super::CAPTURED
        .lock()
        .iter()
        .filter(|(n, g, _)| *n == ns && *g == group)
        .map(|(_, _, m)| m.clone())
        .collect()
}

/// Sub policies: the lookup prefers them, output applies the main policy
/// for the flow after them (IPv6 SAs sorted into processing order), the
/// inbound check wants both policies' templates, a blocking main policy
/// blocks, the depth limit holds, and `XFRMA_POLICY_TYPE` selects and
/// reports the type on GET, DEL, dumps, notifications and FLUSH.
fn smoke_xfrm_sub_policy() -> TestResult {
    in_ns(0x40, |ns| {
        let n = super::net(ns);
        // IPv6: main OUT policy, ESP transport; sub OUT policy, ESP tunnel.
        let main_t = tmpls(&[tmpl(
            AF_INET6,
            IPPROTO_ESP,
            XFRM_MODE_TRANSPORT,
            &[],
            &[],
            1,
        )]);
        let sub_t = tmpls(&[tmpl(AF_INET6, IPPROTO_ESP, XFRM_MODE_TUNNEL, &T6A, &T6B, 2)]);
        let out_main = msg(
            XFRM_MSG_NEWPOLICY,
            NLM_F_ACK,
            &policy6(XFRM_POLICY_OUT, 10, XFRM_POLICY_ALLOW),
            &[(XFRMA_TMPL, &main_t)],
        );
        check!(errno(&req(ns, &out_main)) == 0, "main OUT policy");
        let sub = ptype(XFRM_POLICY_TYPE_SUB);
        let out_sub = msg(
            XFRM_MSG_NEWPOLICY,
            NLM_F_ACK,
            &policy6(XFRM_POLICY_OUT, 10, XFRM_POLICY_ALLOW),
            &[(XFRMA_TMPL, &sub_t), (XFRMA_POLICY_TYPE, &sub)],
        );
        check!(
            errno(&req(ns, &out_sub)) == 0,
            "a sub policy with the same selector is not a duplicate"
        );
        let bad = ptype(2);
        check!(
            errno(&req(
                ns,
                &msg(
                    XFRM_MSG_NEWPOLICY,
                    NLM_F_ACK,
                    &policy6(XFRM_POLICY_OUT, 10, XFRM_POLICY_ALLOW),
                    &[(XFRMA_POLICY_TYPE, &bad)]
                )
            )) == EINVAL,
            "policy type 2 is -EINVAL"
        );
        let fl = flow6(&udp6(A6, B6, b"s")).ok_or("flow6")?;
        let found = n
            .policy_lookup(XFRM_POLICY_OUT, &fl, AF_INET6, 0)
            .ok_or("lookup")?;
        check!(found.ptype == XFRM_POLICY_TYPE_SUB, "sub policy first");

        // Output: the sub policy's tunnel SA and the main policy's
        // transport SA, transport first (`__xfrm6_state_sort_cmp`).
        let tun = esp_sa(ns, AF_INET6, XFRM_MODE_TUNNEL, 0x4002, &T6A, &T6B, 2)?;
        let tr = esp_sa(ns, AF_INET6, XFRM_MODE_TRANSPORT, 0x4001, &A6, &B6, 1)?;
        let xs = resolve_for_test(&n, &fl).map_err(|_| "IPv6 bundle")?;
        check!(xs.len() == 2, "both policies' SAs");
        check!(
            xs[0].spi() == 0x4001 && xs[1].spi() == 0x4002,
            "transport SA before the tunnel SA"
        );

        // Inbound: the sub policy alone would take the tunnel SA; with
        // the main policy the transport SA is needed too.
        let in_main = msg(
            XFRM_MSG_NEWPOLICY,
            NLM_F_ACK,
            &policy6(XFRM_POLICY_IN, 10, XFRM_POLICY_ALLOW),
            &[(XFRMA_TMPL, &main_t)],
        );
        check!(errno(&req(ns, &in_main)) == 0, "main IN policy");
        let in_sub = msg(
            XFRM_MSG_NEWPOLICY,
            NLM_F_ACK,
            &policy6(XFRM_POLICY_IN, 10, XFRM_POLICY_ALLOW),
            &[(XFRMA_TMPL, &sub_t), (XFRMA_POLICY_TYPE, &sub)],
        );
        check!(errno(&req(ns, &in_sub)) == 0, "sub IN policy");
        let rfl = flow6(&udp6(A6, B6, b"r")).ok_or("flow6 in")?;
        let both = [SpEntry::of(&tun), SpEntry::of(&tr)];
        check!(
            policy_check(&n, XFRM_POLICY_IN, &rfl, &both, 0, None, 0) == Some(2),
            "tunnel then transport accepted"
        );
        let before = n.stat(Mib::InTmplMismatch);
        check!(
            policy_check(&n, XFRM_POLICY_IN, &rfl, &both[..1], 0, None, 0).is_none(),
            "the main policy's transport SA is required"
        );
        check!(
            n.stat(Mib::InTmplMismatch) == before + 1,
            "XfrmInTmplMismatch"
        );

        // A BLOCK main policy behind an ALLOW sub policy blocks.
        let blk = msg(
            XFRM_MSG_UPDPOLICY,
            NLM_F_ACK,
            &policy6(XFRM_POLICY_IN, 10, XFRM_POLICY_BLOCK),
            &[],
        );
        check!(errno(&req(ns, &blk)) == 0, "main IN policy now BLOCK");
        check!(
            policy_check(&n, XFRM_POLICY_IN, &rfl, &both, 0, None, 0).is_none()
                && n.stat(Mib::InPolBlock) == 1,
            "BLOCK main policy: XfrmInPolBlock"
        );
        let blk_out = msg(
            XFRM_MSG_UPDPOLICY,
            NLM_F_ACK,
            &policy6(XFRM_POLICY_OUT, 10, XFRM_POLICY_BLOCK),
            &[],
        );
        check!(errno(&req(ns, &blk_out)) == 0, "main OUT policy now BLOCK");
        check!(
            resolve_for_test(&n, &fl).is_err() && n.stat(Mib::OutPolBlock) == 1,
            "BLOCK main policy: XfrmOutPolBlock"
        );

        // Three templates in each: `ti + xfrm_nr >= XFRM_MAX_DEPTH`.
        let three = tmpls(&[
            tmpl(AF_INET6, IPPROTO_ESP, XFRM_MODE_TRANSPORT, &[], &[], 1),
            tmpl(AF_INET6, IPPROTO_ESP, XFRM_MODE_TRANSPORT, &[], &[], 1),
            tmpl(AF_INET6, IPPROTO_ESP, XFRM_MODE_TRANSPORT, &[], &[], 1),
        ]);
        for (ty, t) in [(0u16, &[][..]), (1, &sub[..])] {
            let mut a: Vec<(u16, &[u8])> = alloc::vec![(XFRMA_TMPL, &three[..])];
            if ty == 1 {
                a.push((XFRMA_POLICY_TYPE, t));
            }
            let m = msg(
                XFRM_MSG_UPDPOLICY,
                NLM_F_ACK,
                &policy6(XFRM_POLICY_IN, 10, XFRM_POLICY_ALLOW),
                &a,
            );
            check!(errno(&req(ns, &m)) == 0, "three-template IN policies");
        }
        check!(
            policy_check(&n, XFRM_POLICY_IN, &rfl, &both, 0, None, 0).is_none()
                && n.stat(Mib::InBufferError) == 1,
            "six templates: XfrmInBufferError"
        );

        // GET / dump / DEL by type, FLUSH of the sub policies only.
        let mut id = alloc::vec![0u8; USERPOLICY_ID_LEN];
        UserpolicyId {
            sel: UserpolicyInfo::parse(&policy6(XFRM_POLICY_OUT, 0, 0)).sel,
            index: 0,
            dir: XFRM_POLICY_OUT,
        }
        .write(&mut id);
        let r = req(
            ns,
            &msg(XFRM_MSG_GETPOLICY, 0, &id, &[(XFRMA_POLICY_TYPE, &sub)]),
        );
        check!(r.len() == 1, "GETPOLICY of the sub policy");
        let a = attrs(&r[0], USERPOLICY_INFO_LEN);
        let types: Vec<u16> = a.iter().map(|(t, _)| *t).collect();
        check!(
            types == [XFRMA_TMPL, XFRMA_POLICY_TYPE],
            "templates, then the policy type"
        );
        check!(a[1].1 == sub, "struct xfrm_userpolicy_type, holes zeroed");
        let r = req(ns, &msg(XFRM_MSG_GETPOLICY, 0, &id, &[]));
        check!(
            r.len() == 1
                && attrs(&r[0], USERPOLICY_INFO_LEN)
                    .iter()
                    .any(|(t, d)| *t == XFRMA_POLICY_TYPE && d[..] == ptype(0)),
            "GETPOLICY without a type finds the main policy"
        );
        let dump = req(ns, &msg(XFRM_MSG_GETPOLICY, NLM_F_DUMP, &[], &[]));
        let subs = dump
            .iter()
            .filter(|m| rd_u16(m, 4) == XFRM_MSG_NEWPOLICY)
            .filter(|m| {
                attrs(m, USERPOLICY_INFO_LEN)
                    .iter()
                    .any(|(t, d)| *t == XFRMA_POLICY_TYPE && d[0] == XFRM_POLICY_TYPE_SUB)
            })
            .count();
        check!(subs == 2, "the dump reports both sub policies' type");
        super::CAPTURED.lock().retain(|(n, _, _)| *n != ns);
        check!(
            errno(&req(
                ns,
                &msg(
                    XFRM_MSG_FLUSHPOLICY,
                    NLM_F_ACK,
                    &[],
                    &[(XFRMA_POLICY_TYPE, &sub)]
                )
            )) == 0,
            "FLUSHPOLICY of the sub type"
        );
        let pols = n.policies();
        check!(
            pols.len() == 2 && pols.iter().all(|(_, p)| p.ptype == XFRM_POLICY_TYPE_MAIN),
            "only the main policies are left"
        );
        let flush = captured(ns, XFRMNLGRP_POLICY);
        check!(
            flush.len() == 1
                && rd_u16(&flush[0], 4) == XFRM_MSG_FLUSHPOLICY
                && attrs(&flush[0], 0) == [(XFRMA_POLICY_TYPE, sub.to_vec())],
            "the FLUSHPOLICY event names the type"
        );
        check!(
            errno(&req(
                ns,
                &msg(
                    XFRM_MSG_DELPOLICY,
                    NLM_F_ACK,
                    &id,
                    &[(XFRMA_POLICY_TYPE, &sub)]
                )
            )) == ENOENT,
            "no sub OUT policy left to delete"
        );

        // IPv4 keeps the sub policy's SAs first, unsorted.
        let main4 = tmpls(&[tmpl(AF_INET, IPPROTO_ESP, XFRM_MODE_TRANSPORT, &[], &[], 1)]);
        let sub4 = tmpls(&[tmpl(AF_INET, IPPROTO_ESP, XFRM_MODE_TUNNEL, &O1, &O2, 2)]);
        let p4 = policy_info(XFRM_POLICY_OUT, 10, 0);
        check!(
            errno(&req(
                ns,
                &msg(XFRM_MSG_NEWPOLICY, NLM_F_ACK, &p4, &[(XFRMA_TMPL, &main4)])
            )) == 0
                && errno(&req(
                    ns,
                    &msg(
                        XFRM_MSG_NEWPOLICY,
                        NLM_F_ACK,
                        &p4,
                        &[(XFRMA_TMPL, &sub4), (XFRMA_POLICY_TYPE, &sub)]
                    )
                )) == 0,
            "IPv4 main and sub OUT policies"
        );
        esp_sa(ns, AF_INET, XFRM_MODE_TUNNEL, 0x4004, &O1, &O2, 2)?;
        esp_sa(ns, AF_INET, XFRM_MODE_TRANSPORT, 0x4003, &A, &B, 1)?;
        let fl4 = flow4(&udp4(A, B, b"4")).ok_or("flow4")?;
        let xs = resolve_for_test(&n, &fl4).map_err(|_| "IPv4 bundle")?;
        check!(
            xs.len() == 2 && xs[0].spi() == 0x4004 && xs[1].spi() == 0x4003,
            "IPv4: sub policy's SA, then the main policy's"
        );
        Ok(())
    })
}
kernel_test_in!("net/ipsec", smoke_xfrm_sub_policy);
