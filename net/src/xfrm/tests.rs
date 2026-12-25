// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Related Linux source (v7.3-rc4): net/xfrm/xfrm_user.c, net/ipv4/esp4.c,
// net/ipv4/ah4.c, net/xfrm/xfrm_replay.c, net/xfrm/xfrm_state.c
// Linux kernel credits: see LICENSES.md.

//! Kernel tests for IPsec (`net/ipsec`): `NETLINK_XFRM` round trips,
//! ESP and AH transforms in every mode and family, interop vectors,
//! anti-replay and ESN rollover, lifetime expiry, NAT-T and the inbound
//! policy check.
//!
//! The interop vectors below are NARF's own: `vectors.py` next to this
//! file built them with the Python `cryptography` package (AES-GCM,
//! AES-CBC) and the standard library's `hmac`, independently of this
//! implementation — an RFC 4106 ESP packet (transport, UDP inside), an
//! AES-CBC + HMAC-SHA-256-128 ESP packet (tunnel, RFC 4868), an
//! HMAC-SHA1-96 AH packet (transport, RFC 2404) and an RFC 4309 ESP
//! packet (transport).

use alloc::vec::Vec;

use narf_kernel_test::{kernel_test_in, TestResult};

use super::input::decap_one;
use super::output::{output_one, Way};
use super::policy::{policy_check, SpEntry};
use super::selector::flow4;
use super::state::*;
use super::uapi::*;
use super::Mib;

const GCM_KEY: &[u8] = &[
    0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f,
    0xca, 0xfe, 0xba, 0xbe,
];
const GCM_ESP_PKT: &[u8] = &[
    0x45, 0x00, 0x00, 0x48, 0x12, 0x34, 0x40, 0x00, 0x40, 0x32, 0xa4, 0x4c, 0xc0, 0x00, 0x02, 0x01,
    0xc0, 0x00, 0x02, 0x02, 0x00, 0x00, 0x10, 0x01, 0x00, 0x00, 0x00, 0x01, 0x01, 0x02, 0x03, 0x04,
    0x05, 0x06, 0x07, 0x08, 0x70, 0x45, 0x6f, 0xea, 0xb7, 0x2a, 0x64, 0xe7, 0x8a, 0xfd, 0xb6, 0xe4,
    0x57, 0x2f, 0x78, 0xd3, 0xd8, 0x0c, 0x46, 0x69, 0x82, 0xf3, 0xf1, 0x17, 0x51, 0x68, 0x9f, 0x20,
    0xa6, 0x17, 0x60, 0xdf, 0xe2, 0x1f, 0xc2, 0xe1,
];
const INNER_PKT: &[u8] = &[
    0x45, 0x00, 0x00, 0x26, 0x12, 0x34, 0x40, 0x00, 0x40, 0x11, 0xa4, 0x8f, 0xc0, 0x00, 0x02, 0x01,
    0xc0, 0x00, 0x02, 0x02, 0x04, 0xd2, 0x16, 0x2e, 0x00, 0x12, 0x7c, 0xbe, 0x6e, 0x61, 0x72, 0x66,
    0x2d, 0x69, 0x70, 0x73, 0x65, 0x63,
];
const CBC_EKEY: &[u8] = &[
    0x40, 0x41, 0x42, 0x43, 0x44, 0x45, 0x46, 0x47, 0x48, 0x49, 0x4a, 0x4b, 0x4c, 0x4d, 0x4e, 0x4f,
];
const CBC_AKEY: &[u8] = &[
    0x60, 0x61, 0x62, 0x63, 0x64, 0x65, 0x66, 0x67, 0x68, 0x69, 0x6a, 0x6b, 0x6c, 0x6d, 0x6e, 0x6f,
    0x70, 0x71, 0x72, 0x73, 0x74, 0x75, 0x76, 0x77, 0x78, 0x79, 0x7a, 0x7b, 0x7c, 0x7d, 0x7e, 0x7f,
];
const CBC_ESP_PKT: &[u8] = &[
    0x45, 0x00, 0x00, 0x6c, 0x42, 0x42, 0x40, 0x00, 0x40, 0x32, 0xa3, 0xb3, 0xc6, 0x33, 0x64, 0x01,
    0xc6, 0x33, 0x64, 0x02, 0x00, 0x00, 0x20, 0x02, 0x00, 0x00, 0x00, 0x07, 0xa0, 0xa1, 0xa2, 0xa3,
    0xa4, 0xa5, 0xa6, 0xa7, 0xa8, 0xa9, 0xaa, 0xab, 0xac, 0xad, 0xae, 0xaf, 0x51, 0x67, 0x01, 0x4c,
    0xa4, 0xb5, 0x3a, 0x95, 0x18, 0xcf, 0x50, 0x09, 0xe0, 0xc4, 0xc6, 0xf0, 0x26, 0x87, 0x15, 0x0c,
    0xd3, 0x61, 0xc5, 0xae, 0xd1, 0x30, 0x64, 0xe6, 0x56, 0x44, 0xce, 0x0d, 0xe1, 0xf1, 0xb4, 0xbe,
    0x03, 0x75, 0x80, 0x9a, 0xc9, 0x97, 0xe2, 0x77, 0x56, 0x76, 0xaf, 0x85, 0x63, 0x71, 0x41, 0x30,
    0x56, 0xf7, 0xc9, 0x63, 0xf0, 0xed, 0x78, 0x88, 0x14, 0xbd, 0x43, 0xc4,
];
const AH_KEY: &[u8] = &[
    0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f, 0x10,
    0x11, 0x12, 0x13, 0x14,
];
const AH_PKT: &[u8] = &[
    0x45, 0x10, 0x00, 0x3e, 0x51, 0x51, 0x40, 0x00, 0x40, 0x33, 0x65, 0x28, 0xc0, 0x00, 0x02, 0x01,
    0xc0, 0x00, 0x02, 0x02, 0x11, 0x04, 0x00, 0x00, 0x00, 0x00, 0x30, 0x03, 0x00, 0x00, 0x00, 0x05,
    0xbb, 0xfb, 0xc6, 0x48, 0x76, 0x46, 0x1a, 0xdc, 0x10, 0xd9, 0x58, 0x06, 0x04, 0xd2, 0x16, 0x2e,
    0x00, 0x12, 0x7c, 0xbe, 0x6e, 0x61, 0x72, 0x66, 0x2d, 0x69, 0x70, 0x73, 0x65, 0x63,
];

const CCM_KEY: &[u8] = &[
    0x30, 0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37, 0x38, 0x39, 0x3a, 0x3b, 0x3c, 0x3d, 0x3e, 0x3f,
    0x5a, 0x5b, 0x5c,
];
const CCM_ESP_PKT: &[u8] = &[
    0x45, 0x00, 0x00, 0x48, 0x12, 0x34, 0x40, 0x00, 0x40, 0x32, 0xa4, 0x4c, 0xc0, 0x00, 0x02, 0x01,
    0xc0, 0x00, 0x02, 0x02, 0x00, 0x00, 0x40, 0x04, 0x00, 0x00, 0x00, 0x03, 0x09, 0x08, 0x07, 0x06,
    0x05, 0x04, 0x03, 0x02, 0x29, 0xc6, 0x57, 0x52, 0x4b, 0xec, 0x2c, 0xb8, 0xc1, 0x7b, 0x25, 0x8d,
    0x31, 0x7e, 0x75, 0x06, 0x78, 0x58, 0xaa, 0x96, 0xde, 0xeb, 0x28, 0x6e, 0x54, 0x63, 0xde, 0x93,
    0xc8, 0x13, 0xfd, 0x0f, 0xc6, 0x1d, 0x58, 0x5c,
];

pub(super) const NS_BASE: u64 = 0x1f5e_c000_0000;
pub(super) const A: [u8; 4] = [192, 0, 2, 1];
pub(super) const B: [u8; 4] = [192, 0, 2, 2];
pub(super) const O1: [u8; 4] = [198, 51, 100, 1];
pub(super) const O2: [u8; 4] = [198, 51, 100, 2];
pub(super) const A6: [u8; 16] = [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
pub(super) const B6: [u8; 16] = [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2];
pub(super) const NLM_F_ACK: u16 = 4;
pub(super) const NLM_F_DUMP: u16 = 0x300;
pub(super) const NLM_F_REPLACE: u16 = 0x100;

macro_rules! check {
    ($c:expr, $m:literal) => {
        if !$c {
            return Err($m);
        }
    };
}

pub(super) type R = core::result::Result<(), &'static str>;

/// Run `f` in a fresh namespace, removed afterwards.
pub(super) fn in_ns(k: u64, f: impl FnOnce(u64) -> R) -> TestResult {
    let ns = NS_BASE + k;
    super::remove_namespace(ns);
    let r = f(ns);
    super::remove_namespace(ns);
    super::CAPTURED.lock().retain(|(n, _, _)| *n != ns);
    match r {
        Ok(()) => TestResult::Pass,
        Err(m) => TestResult::Fail(m),
    }
}

pub(super) fn msg(ty: u16, flags: u16, payload: &[u8], attrs: &[(u16, &[u8])]) -> Vec<u8> {
    let mut v = Vec::new();
    v.extend_from_slice(&0u32.to_ne_bytes());
    v.extend_from_slice(&ty.to_ne_bytes());
    v.extend_from_slice(&(flags | 1).to_ne_bytes());
    v.extend_from_slice(&42u32.to_ne_bytes());
    v.extend_from_slice(&0u32.to_ne_bytes());
    v.extend_from_slice(payload);
    v.resize(v.len().div_ceil(4) * 4, 0);
    for (t, d) in attrs {
        v.extend_from_slice(&((4 + d.len()) as u16).to_ne_bytes());
        v.extend_from_slice(&t.to_ne_bytes());
        v.extend_from_slice(d);
        v.resize(v.len().div_ceil(4) * 4, 0);
    }
    let l = v.len() as u32;
    v[..4].copy_from_slice(&l.to_ne_bytes());
    v
}

pub(super) fn req(ns: u64, m: &[u8]) -> Vec<Vec<u8>> {
    super::netlink::handle(ns, true, 777, m)
}

/// The errno of the last `NLMSG_ERROR` in `r` (0 for an ack, -1 none).
pub(super) fn errno(r: &[Vec<u8>]) -> i32 {
    r.iter()
        .rev()
        .find(|m| rd_u16(m, 4) == 2)
        .map_or(-1, |m| -(rd_u32(m, 16) as i32))
}

/// `struct xfrm_algo*`: name, key bits, [ICV / truncation bits], key.
pub(super) fn alg(name: &str, key: &[u8], extra: Option<u32>) -> Vec<u8> {
    let mut v = alloc::vec![0u8; 64];
    v[..name.len()].copy_from_slice(name.as_bytes());
    v.extend_from_slice(&((key.len() * 8) as u32).to_ne_bytes());
    if let Some(e) = extra {
        v.extend_from_slice(&e.to_ne_bytes());
    }
    v.extend_from_slice(key);
    v
}

pub(super) fn addr(a: &[u8]) -> XAddr {
    let mut x = [0u8; 16];
    x[..a.len()].copy_from_slice(a);
    x
}

#[allow(clippy::too_many_arguments)]
pub(super) fn sa(
    proto: u8,
    spi: u32,
    mode: u8,
    family: u16,
    src: &[u8],
    dst: &[u8],
    window: u8,
    flags: u8,
) -> UsersaInfo {
    let host = if family == AF_INET { 32 } else { 128 };
    UsersaInfo {
        sel: Selector {
            family: if mode == XFRM_MODE_BEET { family } else { 0 },
            saddr: addr(src),
            daddr: addr(dst),
            prefixlen_s: if mode == XFRM_MODE_BEET { host } else { 0 },
            prefixlen_d: if mode == XFRM_MODE_BEET { host } else { 0 },
            ..Default::default()
        },
        id: XfrmId {
            daddr: addr(dst),
            spi,
            proto,
        },
        saddr: addr(src),
        lft: LifetimeCfg::default(),
        family,
        mode,
        reqid: 1,
        replay_window: window,
        flags,
        ..Default::default()
    }
}

pub(super) fn add_sa(ns: u64, info: &UsersaInfo, attrs: &[(u16, &[u8])]) -> i32 {
    errno(&req(
        ns,
        &msg(XFRM_MSG_NEWSA, NLM_F_ACK, &info.to_vec(), attrs),
    ))
}

pub(super) fn state(ns: u64, info: &UsersaInfo) -> Option<alloc::sync::Arc<XfrmState>> {
    super::net(ns).state_lookup(&info.id.daddr, info.id.spi, info.id.proto, info.family, 0)
}

pub(super) fn udp4(src: [u8; 4], dst: [u8; 4], data: &[u8]) -> Vec<u8> {
    let mut p = alloc::vec![0u8; 28];
    p[0] = 0x45;
    p[6] = 0x40;
    p[8] = 64;
    p[12..16].copy_from_slice(&src);
    p[16..20].copy_from_slice(&dst);
    p[20..22].copy_from_slice(&1000u16.to_be_bytes());
    p[22..24].copy_from_slice(&2000u16.to_be_bytes());
    p[24..26].copy_from_slice(&((8 + data.len()) as u16).to_be_bytes());
    p.extend_from_slice(data);
    let total = p.len();
    super::input::fix_v4(&mut p[..20], total, IPPROTO_UDP);
    p
}

pub(super) fn udp6(src: [u8; 16], dst: [u8; 16], data: &[u8]) -> Vec<u8> {
    let mut p = alloc::vec![0u8; 48];
    p[0] = 0x60;
    p[4..6].copy_from_slice(&((8 + data.len()) as u16).to_be_bytes());
    p[6] = IPPROTO_UDP;
    p[7] = 64;
    p[8..24].copy_from_slice(&src);
    p[24..40].copy_from_slice(&dst);
    p[40..42].copy_from_slice(&1000u16.to_be_bytes());
    p[42..44].copy_from_slice(&2000u16.to_be_bytes());
    p[44..46].copy_from_slice(&((8 + data.len()) as u16).to_be_bytes());
    p.extend_from_slice(data);
    p
}

/// The bytes in front of the transform of an output packet.
pub(super) fn outer_len(p: &[u8]) -> usize {
    if p[0] >> 4 == 4 {
        usize::from(p[0] & 0x0f) * 4
    } else {
        40
    }
}

// ── NETLINK_XFRM ───────────────────────────────────────────────────────

/// NEWSA / GETSA / dump / DELSA, `-EEXIST`, `-ESRCH`, `-EPERM`, and the
/// SA multicasts.
fn smoke_xfrm_netlink_sa_round_trip() -> TestResult {
    in_ns(1, |ns| {
        let info = sa(
            IPPROTO_ESP,
            0x1001,
            XFRM_MODE_TRANSPORT,
            AF_INET,
            &A,
            &B,
            32,
            0,
        );
        let aead = alg("rfc4106(gcm(aes))", GCM_KEY, Some(128));
        let attrs: &[(u16, &[u8])] = &[(XFRMA_ALG_AEAD, &aead)];
        check!(add_sa(ns, &info, attrs) == 0, "NEWSA");
        check!(
            add_sa(ns, &info, attrs) == EEXIST,
            "duplicate NEWSA is -EEXIST"
        );
        let denied = super::netlink::handle(
            ns,
            false,
            1,
            &msg(XFRM_MSG_NEWSA, NLM_F_ACK, &info.to_vec(), attrs),
        );
        check!(errno(&denied) == EPERM, "no CAP_NET_ADMIN is -EPERM");
        let mut id = [0u8; USERSA_ID_LEN];
        UsersaId {
            daddr: addr(&B),
            spi: 0x1001,
            family: AF_INET,
            proto: IPPROTO_ESP,
        }
        .write(&mut id);
        let r = req(ns, &msg(XFRM_MSG_GETSA, 0, &id, &[]));
        check!(
            r.len() == 1 && rd_u16(&r[0], 4) == XFRM_MSG_NEWSA,
            "GETSA reply"
        );
        let got = UsersaInfo::parse(&r[0][16..]);
        check!(
            got.id.spi == 0x1001 && got.mode == XFRM_MODE_TRANSPORT,
            "GETSA fields"
        );
        check!(
            rd_u32(&r[0], 12) == 777,
            "reply carries the socket's port id"
        );
        // The AEAD attribute echoes the canonical name and key.
        let body = &r[0][16 + USERSA_INFO_LEN..];
        let mut off = 0;
        let mut seen = false;
        while off + 4 <= body.len() {
            let l = usize::from(rd_u16(body, off));
            if l < 4 {
                break;
            }
            if rd_u16(body, off + 2) == XFRMA_ALG_AEAD {
                let d = &body[off + 4..off + l];
                seen = alg_name(d) == "rfc4106(gcm(aes))"
                    && rd_u32(d, 68) == 128
                    && &d[72..] == GCM_KEY;
            }
            off += l.div_ceil(4) * 4;
        }
        check!(seen, "XFRMA_ALG_AEAD round trip");
        let d = req(ns, &msg(XFRM_MSG_GETSA, NLM_F_DUMP, &[], &[]));
        check!(
            d.len() == 2 && rd_u16(&d[1], 4) == 3,
            "dump: one SA then NLMSG_DONE"
        );
        check!(
            errno(&req(ns, &msg(XFRM_MSG_DELSA, NLM_F_ACK, &id, &[]))) == 0,
            "DELSA"
        );
        check!(
            errno(&req(ns, &msg(XFRM_MSG_DELSA, NLM_F_ACK, &id, &[]))) == ESRCH,
            "second DELSA is -ESRCH"
        );
        let groups: Vec<(u32, u16)> = super::CAPTURED
            .lock()
            .iter()
            .filter(|(n, _, _)| *n == ns)
            .map(|(_, g, m)| (*g, rd_u16(m, 4)))
            .collect();
        check!(
            groups.contains(&(XFRMNLGRP_SA, XFRM_MSG_NEWSA)),
            "NEWSA multicast"
        );
        check!(
            groups.contains(&(XFRMNLGRP_SA, XFRM_MSG_DELSA)),
            "DELSA multicast"
        );
        Ok(())
    })
}
kernel_test_in!("net/ipsec", smoke_xfrm_netlink_sa_round_trip);

pub(super) fn policy_info(dir: u8, prio: u32, index: u32) -> Vec<u8> {
    let p = UserpolicyInfo {
        sel: Selector {
            family: AF_INET,
            daddr: addr(&[192, 0, 2, 0]),
            prefixlen_d: 24,
            ..Default::default()
        },
        lft: LifetimeCfg::default(),
        priority: prio,
        index,
        dir,
        action: XFRM_POLICY_ALLOW,
        ..Default::default()
    };
    let mut b = alloc::vec![0u8; USERPOLICY_INFO_LEN];
    p.write(&mut b);
    b
}

fn esp_tmpl(mode: u8, src: &[u8], dst: &[u8]) -> Vec<u8> {
    let t = UserTmpl {
        id: XfrmId {
            daddr: addr(dst),
            spi: 0,
            proto: IPPROTO_ESP,
        },
        family: AF_INET,
        saddr: addr(src),
        reqid: 1,
        mode,
        aalgos: !0,
        ealgos: !0,
        calgos: !0,
        ..Default::default()
    };
    let mut b = alloc::vec![0u8; USER_TMPL_LEN];
    t.write(&mut b);
    b
}

/// NEWPOLICY / UPDPOLICY / GETPOLICY / DELPOLICY / FLUSHPOLICY and
/// GETSPDINFO.
fn smoke_xfrm_netlink_policy_round_trip() -> TestResult {
    in_ns(2, |ns| {
        let t = esp_tmpl(XFRM_MODE_TRANSPORT, &[0; 4], &[0; 4]);
        let p = policy_info(XFRM_POLICY_OUT, 100, 0);
        let new = msg(XFRM_MSG_NEWPOLICY, NLM_F_ACK, &p, &[(XFRMA_TMPL, &t)]);
        check!(errno(&req(ns, &new)) == 0, "NEWPOLICY");
        check!(
            errno(&req(ns, &new)) == EEXIST,
            "duplicate NEWPOLICY is -EEXIST"
        );
        let pols = super::net(ns).policies();
        check!(pols.len() == 1, "one policy");
        let index = pols[0].1.index();
        check!(
            index & 7 == u32::from(XFRM_POLICY_OUT),
            "index carries the direction"
        );
        let upd = msg(
            XFRM_MSG_UPDPOLICY,
            NLM_F_ACK,
            &policy_info(XFRM_POLICY_OUT, 50, 0),
            &[(XFRMA_TMPL, &t)],
        );
        check!(errno(&req(ns, &upd)) == 0, "UPDPOLICY");
        let pols = super::net(ns).policies();
        check!(
            pols.len() == 1 && pols[0].1.index() == index && pols[0].1.priority == 50,
            "UPDPOLICY replaced in place"
        );
        let mut id = alloc::vec![0u8; USERPOLICY_ID_LEN];
        UserpolicyId {
            sel: Selector::default(),
            index,
            dir: XFRM_POLICY_OUT,
        }
        .write(&mut id);
        let r = req(ns, &msg(XFRM_MSG_GETPOLICY, 0, &id, &[]));
        check!(
            r.len() == 1 && rd_u16(&r[0], 4) == XFRM_MSG_NEWPOLICY,
            "GETPOLICY by index"
        );
        let info = req(ns, &msg(XFRM_MSG_GETSPDINFO, 0, &[0; 4], &[]));
        check!(
            info.len() == 1 && rd_u16(&info[0], 4) == XFRM_MSG_NEWSPDINFO,
            "GETSPDINFO"
        );
        check!(
            rd_u32(&info[0], 16 + 4 + 4 + 4) == 1,
            "one outbound policy counted"
        );
        // By selector this time.
        let mut by_sel = alloc::vec![0u8; USERPOLICY_ID_LEN];
        UserpolicyId {
            sel: UserpolicyInfo::parse(&p).sel,
            index: 0,
            dir: XFRM_POLICY_OUT,
        }
        .write(&mut by_sel);
        check!(
            errno(&req(ns, &msg(XFRM_MSG_DELPOLICY, NLM_F_ACK, &by_sel, &[]))) == 0,
            "DELPOLICY by selector"
        );
        check!(
            errno(&req(ns, &msg(XFRM_MSG_DELPOLICY, NLM_F_ACK, &by_sel, &[]))) == ENOENT,
            "second DELPOLICY is -ENOENT"
        );
        check!(errno(&req(ns, &new)) == 0, "NEWPOLICY again");
        check!(
            errno(&req(ns, &msg(XFRM_MSG_FLUSHPOLICY, NLM_F_ACK, &[], &[]))) == 0,
            "FLUSHPOLICY"
        );
        check!(super::net(ns).policies().is_empty(), "flushed");
        check!(
            errno(&req(ns, &msg(XFRM_MSG_MIGRATE, NLM_F_ACK, &id, &[]))) == EINVAL,
            "MIGRATE without XFRMA_MIGRATE is -EINVAL"
        );
        Ok(())
    })
}
kernel_test_in!("net/ipsec", smoke_xfrm_netlink_policy_round_trip);

/// The messages of the dump that `request` starts, each datagram on its own;
/// `between` runs behind the first.
fn dumped(ns: u64, request: &[u8], between: impl FnOnce(&[Vec<u8>])) -> Vec<Vec<Vec<u8>>> {
    use crate::netlink_dump::{messages, Answer, NoSocket};
    let mut between = Some(between);
    let mut datagrams = Vec::new();
    if let Answer::Dump(mut dump) = super::netlink::answer(ns, true, 777, request) {
        while !dump.ended() {
            let datagram = dump.next_datagram(0, 777, false, &NoSocket);
            let listed = messages(&datagram.messages).filter(|m| rd_u16(m, 4) != 3);
            let listed: Vec<Vec<u8>> = listed.map(<[u8]>::to_vec).collect();
            if let Some(between) = between.take() {
                between(&listed);
            }
            datagrams.push(listed);
        }
    }
    datagrams
}

/// A dump of SAs or of policies in several datagrams lists each once, the newest
/// first, whatever is taken out, added or put elsewhere in between.
fn smoke_xfrm_netlink_dump_goes_on_where_it_was() -> TestResult {
    in_ns(97, |ns| {
        const COUNT: u8 = 60;
        let info = |n: u32| sa(IPPROTO_AH, 0x2000 + n, 0, AF_INET, &A, &B, 0, 0);
        let hmac = alg("hmac(sha1)", AH_KEY, None);
        for n in 0..u32::from(COUNT) {
            let added = add_sa(ns, &info(n), &[(XFRMA_ALG_AUTH, &hmac)]);
            check!(added == 0, "NEWSA");
        }
        let spi = |m: &Vec<u8>| u32::from_be_bytes([m[88], m[89], m[90], m[91]]) - 0x2000;
        let request = msg(XFRM_MSG_GETSA, NLM_F_DUMP, &[], &[]);
        let listed = dumped(ns, &request, |first| {
            let last = first.last().map_or(0, spi);
            if let Some(x) = state(ns, &info(last)) {
                super::net(ns).state_delete(&x);
            }
            add_sa(ns, &info(1000), &[(XFRMA_ALG_AUTH, &hmac)]);
        });
        check!(listed.len() > 2, "more than one datagram of SAs");
        let spis = listed.concat().iter().map(spi).collect::<Vec<_>>();
        check!(
            spis.iter().copied().eq((0..u32::from(COUNT)).rev()),
            "each SA once, the newest first"
        );

        let t = esp_tmpl(XFRM_MODE_TRANSPORT, &[0; 4], &[0; 4]);
        for n in 0..COUNT {
            let mut p = policy_info(XFRM_POLICY_OUT, 100, 0);
            p[..4].copy_from_slice(&[10, 0, 0, n]);
            p[42] = 32;
            let new = msg(XFRM_MSG_NEWPOLICY, NLM_F_ACK, &p, &[(XFRMA_TMPL, &t)]);
            check!(errno(&req(ns, &new)) == 0, "NEWPOLICY");
        }
        let request = msg(XFRM_MSG_GETPOLICY, NLM_F_DUMP, &[], &[]);
        let listed = dumped(ns, &request, |_| {
            let mut spd = super::net(ns).spd.lock();
            spd.pols.set_thresholds([(0, 32), (64, 64)]);
        });
        check!(listed.len() > 2, "more than one datagram of policies");
        let hosts = listed.concat().iter().map(|m| m[19]).collect::<Vec<_>>();
        check!(
            hosts.iter().copied().eq((0..COUNT).rev()),
            "each policy once, the newest first"
        );
        Ok(())
    })
}
kernel_test_in!("net/ipsec", smoke_xfrm_netlink_dump_goes_on_where_it_was);

/// ALLOCSPI makes a larval SA that UPDSA completes; an outbound packet
/// with a policy but no SA sends ACQUIRE and leaves a larval SA.
fn smoke_xfrm_allocspi_and_acquire() -> TestResult {
    in_ns(3, |ns| {
        let mut spi = sa(IPPROTO_ESP, 0, XFRM_MODE_TUNNEL, AF_INET, &O1, &O2, 0, 0).to_vec();
        spi.extend_from_slice(&0x500u32.to_ne_bytes());
        spi.extend_from_slice(&0x500u32.to_ne_bytes());
        let r = req(ns, &msg(XFRM_MSG_ALLOCSPI, 0, &spi, &[]));
        check!(
            r.len() == 1 && rd_u16(&r[0], 4) == XFRM_MSG_NEWSA,
            "ALLOCSPI reply"
        );
        check!(
            UsersaInfo::parse(&r[0][16..]).id.spi == 0x500,
            "SPI from the range"
        );
        let info = sa(
            IPPROTO_ESP,
            0x500,
            XFRM_MODE_TUNNEL,
            AF_INET,
            &O1,
            &O2,
            32,
            0,
        );
        let x = state(ns, &info).ok_or("larval SA in the SAD")?;
        check!(x.km_state() == KM_ACQ, "larval");
        let aead = alg("rfc4106(gcm(aes))", GCM_KEY, Some(128));
        let upd = msg(
            XFRM_MSG_UPDSA,
            NLM_F_ACK,
            &info.to_vec(),
            &[(XFRMA_ALG_AEAD, &aead)],
        );
        check!(errno(&req(ns, &upd)) == 0, "UPDSA");
        check!(
            state(ns, &info).is_some_and(|x| x.is_valid()),
            "UPDSA replaced the larval SA"
        );
        // ACQUIRE: a tunnel policy towards O2 whose SA (reqid 9) is missing.
        let n = super::net(ns);
        let mut t = UserTmpl::parse(&esp_tmpl(XFRM_MODE_TUNNEL, &O1, &[198, 51, 100, 9]));
        t.reqid = 9;
        let mut tb = alloc::vec![0u8; USER_TMPL_LEN];
        t.write(&mut tb);
        let p = policy_info(XFRM_POLICY_OUT, 0, 0);
        check!(
            errno(&req(
                ns,
                &msg(XFRM_MSG_NEWPOLICY, NLM_F_ACK, &p, &[(XFRMA_TMPL, &tb)])
            )) == 0,
            "policy"
        );
        super::TEST_KM_ALIVE.store(true, core::sync::atomic::Ordering::Relaxed);
        let fl = flow4(&udp4(A, B, b"x")).ok_or("flow")?;
        let pol = n
            .policy_lookup(XFRM_POLICY_OUT, &fl, AF_INET, 0)
            .ok_or("policy lookup")?;
        let found = n.state_find(&t.id.daddr, &t.saddr, &fl, &pol.tmpls[0], &pol, AF_INET, 0);
        super::TEST_KM_ALIVE.store(false, core::sync::atomic::Ordering::Relaxed);
        check!(
            matches!(found, Found::Pending),
            "state_find asks the key manager"
        );
        let acquired = super::CAPTURED.lock().iter().any(|(n, g, m)| {
            *n == ns && *g == XFRMNLGRP_ACQUIRE && rd_u16(m, 4) == XFRM_MSG_ACQUIRE
        });
        check!(acquired, "XFRM_MSG_ACQUIRE multicast");
        check!(
            n.states()
                .iter()
                .any(|x| x.km_state() == KM_ACQ && x.reqid == 9),
            "larval SA for the ACQUIRE"
        );
        Ok(())
    })
}
kernel_test_in!("net/ipsec", smoke_xfrm_allocspi_and_acquire);

/// Every SPI of a range is given out once, 0 never, then `-ENOENT`; the larval
/// SAs of the range expire together, with one hard expire each.
fn smoke_xfrm_allocspi_uses_the_whole_range() -> TestResult {
    in_ns(0x5e, |ns| {
        let n = super::net(ns);
        let larval = |reqid| {
            n.find_acq(
                &Mark::default(),
                XFRM_MODE_TUNNEL,
                reqid,
                0,
                IPPROTO_ESP,
                &addr(&O2),
                &addr(&O1),
                true,
                AF_INET,
            )
            .ok_or("larval SA")
        };
        for reqid in 0..16 {
            n.alloc_spi(&larval(reqid)?, 0, 16)
                .map_err(|_| "an SPI is free")?;
        }
        let mut spis: Vec<u32> = n.states().iter().map(|x| x.spi()).collect();
        spis.sort_unstable();
        check!(spis.into_iter().eq(1..=16), "each SPI once");
        let late = larval(16)?;
        check!(n.alloc_spi(&late, 0, 16) == Err(ENOENT), "range used up");
        check!(n.alloc_spi(&late, 0, 0) == Err(ENOENT), "0 is no SPI");
        check!(n.alloc_spi(&late, 5, 5) == Err(ENOENT), "SPI in use");
        check!(
            n.alloc_spi(&late, u32::MAX, u32::MAX).is_ok() && late.spi() == u32::MAX,
            "the last SPI"
        );
        let other = n
            .find_acq(
                &Mark::default(),
                XFRM_MODE_TUNNEL,
                17,
                0,
                IPPROTO_ESP,
                &addr(&[198, 51, 100, 3]),
                &addr(&O1),
                true,
                AF_INET,
            )
            .ok_or("larval SA")?;
        check!(
            n.alloc_spi(&other, 5, 5) == Err(ENOENT),
            "SPI in use for another destination"
        );
        tick_at(super::now_secs() + 60);
        check!(n.states().is_empty(), "larval SAs expired");
        let expires = super::CAPTURED
            .lock()
            .iter()
            .filter(|(at, group, _)| *at == ns && *group == XFRMNLGRP_EXPIRE)
            .count();
        check!(expires == 18, "one expire per SA");
        Ok(())
    })
}
kernel_test_in!("net/ipsec", smoke_xfrm_allocspi_uses_the_whole_range);

/// A namespace other than the initial one has at most `MAX_ENTRIES` states and
/// as many policies; what takes the place of another still goes in.
fn smoke_xfrm_namespace_has_room_for_so_many() -> TestResult {
    in_ns(0x5f, |ns| {
        let full = super::MAX_ENTRIES;
        let n = super::net(ns);
        let larval_at = |reqid, spi| {
            XfrmState::larval(
                ns,
                Selector::default(),
                XfrmId {
                    daddr: addr(&O2),
                    spi,
                    proto: IPPROTO_ESP,
                },
                addr(&O1),
                AF_INET,
                XFRM_MODE_TUNNEL,
                reqid,
                Mark::default(),
                0,
                0,
                0,
                0,
            )
        };
        let larval = |reqid| larval_at(reqid, 0);
        let many = larval(8);
        for _ in 1..full {
            n.sad.lock().add(many.clone());
        }
        n.sad.lock().add(larval(7));
        super::active_add(full);
        let aead = alg("rfc4106(gcm(aes))", GCM_KEY, Some(128));
        let attrs: &[(u16, &[u8])] = &[(XFRMA_ALG_AEAD, &aead)];
        let mut info = sa(
            IPPROTO_ESP,
            0x5f01,
            XFRM_MODE_TUNNEL,
            AF_INET,
            &O1,
            &O2,
            32,
            0,
        );
        check!(add_sa(ns, &info, attrs) == ENOMEM, "no room for an SA");
        // The copy of an SA that moves takes the original's place.
        let copy = larval_at(9, 0x5f02);
        check!(n.state_add_beside(&copy, true).is_ok(), "a moved SA");
        n.state_delete(&copy);
        info.reqid = 7;
        check!(add_sa(ns, &info, attrs) == 0, "an SA for a larval one");
        let policy = |prio, sport: u16| {
            let mut p = UserpolicyInfo::parse(&policy_info(XFRM_POLICY_OUT, prio, 0));
            p.sel.sport = sport;
            p.sel.sport_mask = 0xffff;
            let mut b = alloc::vec![0u8; USERPOLICY_INFO_LEN];
            p.write(&mut b);
            b
        };
        let new = |p: &[u8]| errno(&req(ns, &msg(XFRM_MSG_NEWPOLICY, NLM_F_ACK, p, &[])));
        check!(new(&policy(1, 1)) == 0, "NEWPOLICY");
        let (_, first) = n.policies().remove(0);
        for _ in 1..full {
            n.spd.lock().pols.add(XFRM_POLICY_IN, first.clone());
        }
        super::active_add(full - 1);
        check!(new(&policy(1, 2)) == ENOMEM, "no room for a policy");
        let upd = msg(XFRM_MSG_UPDPOLICY, NLM_F_ACK, &policy(2, 1), &[]);
        check!(errno(&req(ns, &upd)) == 0, "a policy for its former self");
        Ok(())
    })
}
kernel_test_in!("net/ipsec", smoke_xfrm_namespace_has_room_for_so_many);

// ── ESP / AH ───────────────────────────────────────────────────────────

/// Packets built by an independent implementation decrypt and verify:
/// RFC 4106 and RFC 4309 ESP (transport), AES-CBC + HMAC-SHA-256-128 ESP
/// (tunnel), HMAC-SHA1-96 AH (transport).
fn smoke_xfrm_interop_vectors() -> TestResult {
    in_ns(4, |ns| {
        let gcm = sa(
            IPPROTO_ESP,
            0x1001,
            XFRM_MODE_TRANSPORT,
            AF_INET,
            &A,
            &B,
            32,
            0,
        );
        let aead = alg("rfc4106(gcm(aes))", GCM_KEY, Some(128));
        check!(
            add_sa(ns, &gcm, &[(XFRMA_ALG_AEAD, &aead)]) == 0,
            "rfc4106 SA"
        );
        let x = state(ns, &gcm).ok_or("rfc4106 lookup")?;
        let (inner, _) = decap_one(&x, GCM_ESP_PKT, AF_INET, 20, IPPROTO_ESP, false)
            .map_err(|_| "rfc4106 decap")?;
        check!(inner == INNER_PKT, "rfc4106 plaintext");
        let ccm = sa(
            IPPROTO_ESP,
            0x4004,
            XFRM_MODE_TRANSPORT,
            AF_INET,
            &A,
            &B,
            32,
            0,
        );
        let caead = alg("rfc4309(ccm(aes))", CCM_KEY, Some(128));
        check!(
            add_sa(ns, &ccm, &[(XFRMA_ALG_AEAD, &caead)]) == 0,
            "rfc4309 SA"
        );
        let x = state(ns, &ccm).ok_or("rfc4309 lookup")?;
        let (inner, _) = decap_one(&x, CCM_ESP_PKT, AF_INET, 20, IPPROTO_ESP, false)
            .map_err(|_| "rfc4309 decap")?;
        check!(inner == INNER_PKT, "rfc4309 plaintext");
        let cbc = sa(
            IPPROTO_ESP,
            0x2002,
            XFRM_MODE_TUNNEL,
            AF_INET,
            &O1,
            &O2,
            32,
            0,
        );
        let e = alg("cbc(aes)", CBC_EKEY, None);
        let a = alg("hmac(sha256)", CBC_AKEY, Some(128));
        check!(
            add_sa(
                ns,
                &cbc,
                &[(XFRMA_ALG_CRYPT, &e), (XFRMA_ALG_AUTH_TRUNC, &a)]
            ) == 0,
            "cbc SA"
        );
        let x = state(ns, &cbc).ok_or("cbc lookup")?;
        let (inner, _) =
            decap_one(&x, CBC_ESP_PKT, AF_INET, 20, IPPROTO_ESP, false).map_err(|_| "cbc decap")?;
        check!(inner == INNER_PKT, "cbc tunnel inner packet");
        let ah = sa(
            IPPROTO_AH,
            0x3003,
            XFRM_MODE_TRANSPORT,
            AF_INET,
            &A,
            &B,
            32,
            0,
        );
        let k = alg("hmac(sha1)", AH_KEY, None);
        check!(add_sa(ns, &ah, &[(XFRMA_ALG_AUTH, &k)]) == 0, "AH SA");
        let x = state(ns, &ah).ok_or("AH lookup")?;
        let (inner, _) =
            decap_one(&x, AH_PKT, AF_INET, 20, IPPROTO_AH, false).map_err(|_| "AH verify")?;
        check!(
            inner[9] == IPPROTO_UDP && inner[20..] == INNER_PKT[20..],
            "AH payload"
        );
        let mut bad = AH_PKT.to_vec();
        bad[60] ^= 1;
        let mut ah2 = ah;
        ah2.id.spi = 0x3004;
        bad[24..28].copy_from_slice(&0x3004u32.to_be_bytes());
        check!(add_sa(ns, &ah2, &[(XFRMA_ALG_AUTH, &k)]) == 0, "AH SA 2");
        let x2 = state(ns, &ah2).ok_or("AH 2 lookup")?;
        check!(
            decap_one(&x2, &bad, AF_INET, 20, IPPROTO_AH, false) == Err(Mib::InStateProtoError),
            "a corrupted AH packet fails the ICV"
        );
        check!(
            x2.dynm.lock().stats.integrity_failed == 1,
            "integrity_failed counted"
        );
        Ok(())
    })
}
kernel_test_in!("net/ipsec", smoke_xfrm_interop_vectors);

/// Output then input through the same SA for each algorithm, mode and
/// family.
/// One SA suite: protocol, its netlink algorithm attributes, and whether
/// the suite is required (a missing algorithm fails the test rather than
/// skipping the suite).
type Suite = (u8, Vec<(u16, Vec<u8>)>, bool);

fn smoke_xfrm_esp_ah_round_trips() -> TestResult {
    in_ns(5, |ns| {
        let k16: Vec<u8> = (0..16).collect();
        let k20: Vec<u8> = (0..20).collect();
        let k19: Vec<u8> = (0..19).collect();
        let k32: Vec<u8> = (0..32).collect();
        let k36: Vec<u8> = (0..36).collect();
        let aead = |n: &str, k: &[u8], icv: u32| alg(n, k, Some(icv));
        let suites: Vec<Suite> = alloc::vec![
            (
                IPPROTO_ESP,
                alloc::vec![(XFRMA_ALG_AEAD, aead("rfc4106(gcm(aes))", &k20, 128))],
                true
            ),
            (
                IPPROTO_ESP,
                alloc::vec![(XFRMA_ALG_AEAD, aead("rfc4106(gcm(aes))", &k20, 64))],
                true
            ),
            (
                IPPROTO_ESP,
                alloc::vec![(XFRMA_ALG_AEAD, aead("rfc4309(ccm(aes))", &k19, 128))],
                true
            ),
            (
                IPPROTO_ESP,
                alloc::vec![(XFRMA_ALG_AEAD, aead("rfc4543(gcm(aes))", &k20, 128))],
                true
            ),
            (
                IPPROTO_ESP,
                alloc::vec![(
                    XFRMA_ALG_AEAD,
                    aead("rfc7539esp(chacha20,poly1305)", &k36, 128)
                )],
                true
            ),
            (
                IPPROTO_ESP,
                alloc::vec![
                    (XFRMA_ALG_CRYPT, alg("cbc(aes)", &k16, None)),
                    (XFRMA_ALG_AUTH_TRUNC, alg("hmac(sha256)", &k32, Some(128)))
                ],
                true
            ),
            (
                IPPROTO_ESP,
                alloc::vec![
                    (XFRMA_ALG_CRYPT, alg("cbc(aes)", &k32, None)),
                    (XFRMA_ALG_AUTH, alg("hmac(sha1)", &k20, None))
                ],
                true
            ),
            (
                IPPROTO_ESP,
                alloc::vec![
                    (XFRMA_ALG_CRYPT, alg("rfc3686(ctr(aes))", &k20, None)),
                    (
                        XFRMA_ALG_AUTH,
                        alg("hmac(sha512)", &(0..64).collect::<Vec<u8>>(), None)
                    )
                ],
                true
            ),
            (
                IPPROTO_ESP,
                alloc::vec![
                    (XFRMA_ALG_CRYPT, alg("ecb(cipher_null)", &[], None)),
                    (XFRMA_ALG_AUTH, alg("hmac(sha256)", &k32, None))
                ],
                true
            ),
            // The null halves from the crypto API (`ecb(cipher_null)`,
            // `digest_null`), RFC 2410 / RFC 4303 §3.2.
            (
                IPPROTO_ESP,
                alloc::vec![
                    (XFRMA_ALG_CRYPT, alg("cbc(aes)", &k16, None)),
                    (XFRMA_ALG_AUTH, alg("digest_null", &[], None))
                ],
                true
            ),
            (
                IPPROTO_ESP,
                alloc::vec![
                    (XFRMA_ALG_CRYPT, alg("rfc3686(ctr(aes))", &k20, None)),
                    (XFRMA_ALG_AUTH, alg("digest_null", &[], None))
                ],
                true
            ),
            (
                IPPROTO_ESP,
                alloc::vec![
                    (XFRMA_ALG_CRYPT, alg("ecb(cipher_null)", &[], None)),
                    (XFRMA_ALG_AUTH, alg("digest_null", &[], None))
                ],
                true
            ),
            (
                IPPROTO_AH,
                alloc::vec![(XFRMA_ALG_AUTH, alg("hmac(sha256)", &k32, None))],
                true
            ),
            (
                IPPROTO_AH,
                alloc::vec![(XFRMA_ALG_AUTH, alg("xcbc(aes)", &k16, None))],
                true
            ),
            (
                IPPROTO_AH,
                alloc::vec![(XFRMA_ALG_AUTH_TRUNC, alg("cmac(aes)", &k16, Some(96)))],
                true
            ),
        ];
        let mut spi = 0x100;
        for (proto, attrs, required) in &suites {
            for mode in [XFRM_MODE_TRANSPORT, XFRM_MODE_TUNNEL, XFRM_MODE_BEET] {
                for v6 in [false, true] {
                    spi += 1;
                    let (family, src, dst, pkt): (u16, Vec<u8>, Vec<u8>, Vec<u8>) = if v6 {
                        (
                            AF_INET6,
                            A6.to_vec(),
                            B6.to_vec(),
                            udp6(A6, B6, b"round trip"),
                        )
                    } else {
                        (AF_INET, A.to_vec(), B.to_vec(), udp4(A, B, b"round trip"))
                    };
                    let info = sa(*proto, spi, mode, family, &src, &dst, 32, 0);
                    let a: Vec<(u16, &[u8])> =
                        attrs.iter().map(|(t, d)| (*t, d.as_slice())).collect();
                    let e = add_sa(ns, &info, &a);
                    if e != 0 && !required {
                        continue;
                    }
                    check!(e == 0, "NEWSA for a round trip");
                    let x = state(ns, &info).ok_or("round-trip SA")?;
                    let out = output_one(&x, pkt.clone()).map_err(|_| "output")?;
                    check!(out != pkt, "transformed");
                    let off = outer_len(&out);
                    let (back, _) =
                        decap_one(&x, &out, family, off, *proto, false).map_err(|_| "input")?;
                    check!(back == pkt, "round trip restores the packet");
                }
            }
        }
        Ok(())
    })
}
kernel_test_in!("net/ipsec", smoke_xfrm_esp_ah_round_trips);

/// Anti-replay: a repeated packet is refused; ESN: the high half rolls
/// over and still authenticates; a non-ESN SA refuses to wrap.
fn smoke_xfrm_replay_and_esn() -> TestResult {
    in_ns(6, |ns| {
        let aead = alg("rfc4106(gcm(aes))", GCM_KEY, Some(128));
        let info = sa(
            IPPROTO_ESP,
            0x600,
            XFRM_MODE_TRANSPORT,
            AF_INET,
            &A,
            &B,
            32,
            0,
        );
        check!(add_sa(ns, &info, &[(XFRMA_ALG_AEAD, &aead)]) == 0, "SA");
        let x = state(ns, &info).ok_or("SA lookup")?;
        let p1 = output_one(&x, udp4(A, B, b"one")).map_err(|_| "out 1")?;
        let p2 = output_one(&x, udp4(A, B, b"two")).map_err(|_| "out 2")?;
        check!(
            decap_one(&x, &p2, AF_INET, 20, IPPROTO_ESP, false).is_ok(),
            "in 2"
        );
        check!(
            decap_one(&x, &p1, AF_INET, 20, IPPROTO_ESP, false).is_ok(),
            "in 1 (late, in window)"
        );
        check!(
            decap_one(&x, &p1, AF_INET, 20, IPPROTO_ESP, false) == Err(Mib::InStateSeqError),
            "replay refused"
        );
        check!(x.dynm.lock().stats.replay == 1, "replay counted");
        // ESN, a 128-packet window, sequence numbers about to wrap.
        let esn = sa(
            IPPROTO_ESP,
            0x601,
            XFRM_MODE_TRANSPORT,
            AF_INET,
            &A,
            &B,
            0,
            XFRM_STATE_ESN,
        );
        let mut r = alloc::vec![0u8; REPLAY_STATE_ESN_LEN + 16];
        wr_u32(&mut r, 0, 4);
        wr_u32(&mut r, 4, 0xffff_fffe);
        wr_u32(&mut r, 8, 0xffff_fff0);
        wr_u32(&mut r, 20, 128);
        check!(
            add_sa(
                ns,
                &esn,
                &[(XFRMA_ALG_AEAD, &aead), (XFRMA_REPLAY_ESN_VAL, &r)]
            ) == 0,
            "ESN SA"
        );
        let x = state(ns, &esn).ok_or("ESN lookup")?;
        let a = output_one(&x, udp4(A, B, b"a")).map_err(|_| "esn out a")?;
        let b = output_one(&x, udp4(A, B, b"b")).map_err(|_| "esn out b")?;
        check!(
            rd_be32(&a, 24) == 0xffff_ffff && rd_be32(&b, 24) == 0,
            "low half wraps"
        );
        check!(
            x.dynm
                .lock()
                .replay
                .esn_state()
                .is_some_and(|s| s.oseq_hi == 1),
            "high half incremented"
        );
        check!(
            decap_one(&x, &a, AF_INET, 20, IPPROTO_ESP, false).is_ok(),
            "esn in a"
        );
        check!(
            decap_one(&x, &b, AF_INET, 20, IPPROTO_ESP, false).is_ok(),
            "esn in b (high half 1)"
        );
        check!(
            decap_one(&x, &a, AF_INET, 20, IPPROTO_ESP, false).is_err(),
            "esn replay refused"
        );
        // authencesn: CBC + HMAC with the high half in the ICV.
        let esn2 = sa(
            IPPROTO_ESP,
            0x603,
            XFRM_MODE_TRANSPORT,
            AF_INET,
            &A,
            &B,
            0,
            XFRM_STATE_ESN,
        );
        let ek: Vec<u8> = (0..16).collect();
        let ak: Vec<u8> = (0..32).collect();
        let crypt = alg("cbc(aes)", &ek, None);
        let auth = alg("hmac(sha256)", &ak, Some(128));
        let attrs: &[(u16, &[u8])] = &[
            (XFRMA_ALG_CRYPT, &crypt),
            (XFRMA_ALG_AUTH_TRUNC, &auth),
            (XFRMA_REPLAY_ESN_VAL, &r),
        ];
        check!(add_sa(ns, &esn2, attrs) == 0, "authencesn SA");
        let x = state(ns, &esn2).ok_or("authencesn lookup")?;
        let a = output_one(&x, udp4(A, B, b"c")).map_err(|_| "authencesn out a")?;
        let b = output_one(&x, udp4(A, B, b"d")).map_err(|_| "authencesn out b")?;
        check!(
            decap_one(&x, &a, AF_INET, 20, IPPROTO_ESP, false).is_ok(),
            "authencesn in a"
        );
        check!(
            decap_one(&x, &b, AF_INET, 20, IPPROTO_ESP, false).is_ok(),
            "authencesn in b"
        );
        // Without ESN the counter may not wrap.
        let legacy = sa(
            IPPROTO_ESP,
            0x602,
            XFRM_MODE_TRANSPORT,
            AF_INET,
            &A,
            &B,
            32,
            0,
        );
        let mut rv = [0u8; REPLAY_STATE_LEN];
        wr_u32(&mut rv, 0, 0xffff_ffff);
        check!(
            add_sa(
                ns,
                &legacy,
                &[(XFRMA_ALG_AEAD, &aead), (XFRMA_REPLAY_VAL, &rv)]
            ) == 0,
            "legacy SA"
        );
        let x = state(ns, &legacy).ok_or("legacy lookup")?;
        check!(
            output_one(&x, udp4(A, B, b"z")) == Err(Mib::OutStateSeqError),
            "no wrap without ESN"
        );
        Ok(())
    })
}
kernel_test_in!("net/ipsec", smoke_xfrm_replay_and_esn);

/// Soft then hard time expiry (`XFRM_MSG_EXPIRE`), a byte limit, and
/// GETAE / NEWAE.
fn smoke_xfrm_lifetime_expire() -> TestResult {
    in_ns(7, |ns| {
        let aead = alg("rfc4106(gcm(aes))", GCM_KEY, Some(128));
        let mut info = sa(
            IPPROTO_ESP,
            0x700,
            XFRM_MODE_TRANSPORT,
            AF_INET,
            &A,
            &B,
            32,
            0,
        );
        info.lft.soft_add_expires_seconds = 10;
        info.lft.hard_add_expires_seconds = 20;
        check!(add_sa(ns, &info, &[(XFRMA_ALG_AEAD, &aead)]) == 0, "SA");
        let x = state(ns, &info).ok_or("lookup")?;
        let added = x.dynm.lock().curlft.add_time;
        let expires = |hard: u8| {
            super::CAPTURED.lock().iter().any(|(n, g, m)| {
                *n == ns
                    && *g == XFRMNLGRP_EXPIRE
                    && rd_u16(m, 4) == XFRM_MSG_EXPIRE
                    && m[16 + USERSA_INFO_LEN] == hard
            })
        };
        super::state::tick_at(added + 5);
        check!(!expires(0), "nothing before the soft limit");
        super::state::tick_at(added + 11);
        check!(expires(0) && x.dying(), "soft expire");
        super::state::tick_at(added + 21);
        check!(expires(1), "hard expire");
        check!(state(ns, &info).is_none(), "hard expiry deletes the SA");
        // A byte limit trips on the packet path.
        let mut b = sa(
            IPPROTO_ESP,
            0x701,
            XFRM_MODE_TRANSPORT,
            AF_INET,
            &A,
            &B,
            32,
            0,
        );
        b.lft.soft_byte_limit = 10;
        check!(add_sa(ns, &b, &[(XFRMA_ALG_AEAD, &aead)]) == 0, "byte SA");
        let x = state(ns, &b).ok_or("byte lookup")?;
        let _ = output_one(&x, udp4(A, B, b"0123456789")).map_err(|_| "out")?;
        let _ = output_one(&x, udp4(A, B, b"0123456789")).map_err(|_| "out 2")?;
        check!(x.dying(), "soft byte limit");
        // GETAE reports the counters; NEWAE without NLM_F_REPLACE is -EINVAL.
        let mut ae = [0u8; AEVENT_ID_LEN];
        UsersaId {
            daddr: addr(&B),
            spi: 0x701,
            family: AF_INET,
            proto: IPPROTO_ESP,
        }
        .write(&mut ae);
        let r = req(ns, &msg(XFRM_MSG_GETAE, 0, &ae, &[]));
        check!(r.len() == 1 && rd_u16(&r[0], 4) == XFRM_MSG_NEWAE, "GETAE");
        let mut lt = [0u8; LIFETIME_CUR_LEN];
        LifetimeCur::default().write(&mut lt);
        check!(
            errno(&req(
                ns,
                &msg(XFRM_MSG_NEWAE, NLM_F_ACK, &ae, &[(XFRMA_LTIME_VAL, &lt)])
            )) == EINVAL,
            "NEWAE needs NLM_F_REPLACE"
        );
        check!(
            errno(&req(
                ns,
                &msg(
                    XFRM_MSG_NEWAE,
                    NLM_F_ACK | NLM_F_REPLACE,
                    &ae,
                    &[(XFRMA_LTIME_VAL, &lt)]
                )
            )) == 0,
            "NEWAE"
        );
        check!(
            x.dynm.lock().curlft.bytes == 0,
            "NEWAE reset the byte count"
        );
        Ok(())
    })
}
kernel_test_in!("net/ipsec", smoke_xfrm_lifetime_expire);

/// ESP-in-UDP (RFC 3948): the UDP header goes between the outer IP
/// header and ESP, and comes off on input.
fn smoke_xfrm_natt_encap() -> TestResult {
    in_ns(8, |ns| {
        let aead = alg("rfc4106(gcm(aes))", GCM_KEY, Some(128));
        let info = sa(
            IPPROTO_ESP,
            0x800,
            XFRM_MODE_TUNNEL,
            AF_INET,
            &O1,
            &O2,
            32,
            0,
        );
        let mut enc = [0u8; ENCAP_TMPL_LEN];
        EncapTmpl {
            encap_type: UDP_ENCAP_ESPINUDP,
            sport: 4500,
            dport: 4501,
            oa: [0; 16],
        }
        .write(&mut enc);
        check!(
            add_sa(ns, &info, &[(XFRMA_ALG_AEAD, &aead), (XFRMA_ENCAP, &enc)]) == 0,
            "NAT-T SA"
        );
        let x = state(ns, &info).ok_or("lookup")?;
        let pkt = udp4(A, B, b"behind a NAT");
        let out = output_one(&x, pkt.clone()).map_err(|_| "out")?;
        check!(out[9] == IPPROTO_UDP, "outer protocol UDP");
        check!(
            rd_be16(&out, 20) == 4500 && rd_be16(&out, 22) == 4501,
            "encapsulation ports"
        );
        check!(rd_be32(&out, 28) == 0x800, "ESP after the UDP header");
        let (back, csum_ok) =
            decap_one(&x, &out, AF_INET, 28, IPPROTO_ESP, true).map_err(|_| "in")?;
        check!(back == pkt && !csum_ok, "tunnel inner packet");
        Ok(())
    })
}
kernel_test_in!("net/ipsec", smoke_xfrm_natt_encap);

/// The inbound policy check: a plaintext packet a policy wants
/// protected is dropped, the same flow through a matching SA passes, a
/// BLOCK policy drops, and the default action applies to unmatched flows.
fn smoke_xfrm_policy_check() -> TestResult {
    in_ns(9, |ns| {
        let n = super::net(ns);
        let t = esp_tmpl(XFRM_MODE_TRANSPORT, &[0; 4], &[0; 4]);
        let p = policy_info(XFRM_POLICY_IN, 0, 0);
        check!(
            errno(&req(
                ns,
                &msg(XFRM_MSG_NEWPOLICY, NLM_F_ACK, &p, &[(XFRMA_TMPL, &t)])
            )) == 0,
            "IN policy"
        );
        let fl = flow4(&udp4(A, B, b"p")).ok_or("flow")?;
        check!(
            policy_check(&n, XFRM_POLICY_IN, &fl, &[], 0, None, 0).is_none(),
            "plaintext refused"
        );
        check!(n.stat(Mib::InTmplMismatch) == 1, "XfrmInTmplMismatch");
        let aead = alg("rfc4106(gcm(aes))", GCM_KEY, Some(128));
        let info = sa(
            IPPROTO_ESP,
            0x900,
            XFRM_MODE_TRANSPORT,
            AF_INET,
            &A,
            &B,
            32,
            0,
        );
        check!(add_sa(ns, &info, &[(XFRMA_ALG_AEAD, &aead)]) == 0, "SA");
        let x = state(ns, &info).ok_or("lookup")?;
        let sp = [SpEntry::of(&x)];
        check!(
            policy_check(&n, XFRM_POLICY_IN, &fl, &sp, 0, None, 0) == Some(1),
            "protected flow accepted"
        );
        let other = flow4(&udp4(A, [10, 0, 0, 1], b"p")).ok_or("flow 2")?;
        check!(
            policy_check(&n, XFRM_POLICY_IN, &other, &[], 0, None, 0).is_some(),
            "no policy: default accept"
        );
        let mut d = [XFRM_USERPOLICY_BLOCK, 0, 0];
        check!(
            errno(&req(ns, &msg(XFRM_MSG_SETDEFAULT, NLM_F_ACK, &d, &[]))) == 0,
            "SETDEFAULT"
        );
        check!(
            policy_check(&n, XFRM_POLICY_IN, &other, &[], 0, None, 0).is_none(),
            "default block"
        );
        d[0] = XFRM_USERPOLICY_ACCEPT;
        check!(
            errno(&req(ns, &msg(XFRM_MSG_SETDEFAULT, NLM_F_ACK, &d, &[]))) == 0,
            "SETDEFAULT accept"
        );
        let mut blk = UserpolicyInfo::parse(&policy_info(XFRM_POLICY_IN, 0, 0));
        blk.action = XFRM_POLICY_BLOCK;
        blk.sel.daddr = addr(&[10, 0, 0, 0]);
        blk.sel.prefixlen_d = 8;
        let mut bb = alloc::vec![0u8; USERPOLICY_INFO_LEN];
        blk.write(&mut bb);
        check!(
            errno(&req(ns, &msg(XFRM_MSG_NEWPOLICY, NLM_F_ACK, &bb, &[]))) == 0,
            "BLOCK policy"
        );
        check!(
            policy_check(&n, XFRM_POLICY_IN, &other, &[], 0, None, 0).is_none(),
            "BLOCK drops"
        );
        check!(n.stat(Mib::InPolBlock) == 1, "XfrmInPolBlock");
        Ok(())
    })
}
kernel_test_in!("net/ipsec", smoke_xfrm_policy_check);

/// ESP's null halves come from the crypto API (C05a): `ecb(cipher_null)`
/// is the `ecb` template instantiated over the `cipher_null` cipher and
/// `digest_null` the registered null hash (Linux `crypto/crypto_null.c`),
/// neither composed in `algo.rs` any more.
fn smoke_xfrm_null_algorithms_from_crypto_api() -> TestResult {
    use super::algo::{AlgSpec, EspCrypto};
    use narf_crypto::api;
    fn spec(name: &str, key: &[u8], icv_bits: u32) -> AlgSpec {
        AlgSpec {
            name: alloc::string::String::from(name),
            key: zeroize::Zeroizing::new(key.to_vec()),
            key_bits: (key.len() * 8) as u32,
            icv_bits,
        }
    }
    let run = || -> R {
        let null = EspCrypto::new_split(
            &spec("ecb(cipher_null)", &[], 0),
            Some(&spec("digest_null", &[], 0)),
            false,
        )
        .map_err(|_| "ecb(cipher_null) + digest_null")?;
        check!(
            (null.iv_len, null.block, null.icv_len) == (0, 4, 0),
            "null suite sizes"
        );
        let p = b"null payload\x01\x02\x02\x04".to_vec();
        let c = null.seal(0x300, 7, None, &p).map_err(|_| "null seal")?;
        check!(c == p, "ENCR_NULL leaves the payload as it is");
        check!(
            null.open(0x300, 7, None, &c).ok() == Some(p.clone()),
            "null open"
        );
        let names: Vec<(alloc::string::String, alloc::string::String)> = api::list()
            .into_iter()
            .map(|r| (r.info.name, r.info.driver))
            .collect();
        let has = |n: &str, d: &str| names.iter().any(|(a, b)| a == n && b == d);
        check!(
            has("ecb(cipher_null)", "ecb(cipher_null-generic)"),
            "ecb(cipher_null) is the template instance"
        );
        check!(
            has("digest_null", "digest_null-generic"),
            "digest_null registered"
        );
        // Linux's `null_skcipher_setkey` limits: a key is refused.
        check!(
            EspCrypto::new_split(&spec("ecb(cipher_null)", &[1u8; 8], 0), None, false).is_err(),
            "a key for ecb(cipher_null)"
        );
        // AES-CBC without integrity: no ICV, the block's IV.
        let cbc = EspCrypto::new_split(
            &spec("cbc(aes)", &[9u8; 16], 0),
            Some(&spec("digest_null", &[], 0)),
            true,
        )
        .map_err(|_| "cbc(aes) + digest_null")?;
        check!(
            (cbc.iv_len, cbc.block, cbc.icv_len) == (16, 16, 0),
            "cbc + digest_null sizes"
        );
        let p = alloc::vec![0x5au8; 32];
        let c = cbc.seal(0x301, 1, Some(0), &p).map_err(|_| "cbc seal")?;
        check!(c.len() == 16 + 32 && c[16..] != p[..], "encrypted");
        check!(cbc.open(0x301, 1, Some(0), &c).ok() == Some(p), "cbc open");
        Ok(())
    };
    match run() {
        Ok(()) => TestResult::Pass,
        Err(m) => TestResult::Fail(m),
    }
}
kernel_test_in!("net/ipsec", smoke_xfrm_null_algorithms_from_crypto_api);

/// `xfrm4_remove_tunnel_encap`: a tunnel SA's packet marked CE on the way
/// marks the inner packet, whose checksum follows; an inner header that is
/// shorter than an IPv4 header, or longer than the packet that carries it, is
/// a mode error.
fn smoke_xfrm_tunnel_decap_checks_the_inner_header() -> TestResult {
    in_ns(0x5d, |ns| {
        let info = sa(
            IPPROTO_ESP,
            0x5d01,
            XFRM_MODE_TUNNEL,
            AF_INET,
            &O1,
            &O2,
            32,
            0,
        );
        let aead = alg("rfc4106(gcm(aes))", GCM_KEY, Some(128));
        check!(
            add_sa(ns, &info, &[(XFRMA_ALG_AEAD, &aead)]) == 0,
            "tunnel SA"
        );
        let x = state(ns, &info).ok_or("tunnel lookup")?;
        // The inner packet arrives through the tunnel with its outer header
        // marked CE by a router (ESP does not cover that header).
        let through = |mut inner: Vec<u8>| {
            inner[1] = 2;
            let mut out = output_one(&x, inner).map_err(|_| Mib::OutError)?;
            out[1] |= 3;
            decap_one(&x, &out, AF_INET, 20, IPPROTO_ESP, false)
        };
        let sent = udp4(A, B, b"ecn");
        let (got, _) = through(sent.clone()).map_err(|_| "ordinary tunnel decap")?;
        check!(got[1] == 3, "CE carried to the inner header");
        check!(
            super::input::ip_csum(&got[..20]) == 0,
            "inner checksum follows"
        );
        check!(
            got.len() == sent.len() && got[12..] == sent[12..],
            "the rest of the inner packet is unchanged"
        );
        for first in [0x4f, 0x44] {
            let mut short = sent[..20].to_vec();
            short[0] = first;
            check!(
                through(short) == Err(Mib::InStateModeError),
                "an inner header that is not there is a mode error"
            );
        }
        Ok(())
    })
}
kernel_test_in!("net/ipsec", smoke_xfrm_tunnel_decap_checks_the_inner_header);

/// `xfrm_dst_lookup`: the packets of an SA are routed by its addresses, its
/// XFRMA_SET_MARK and its encapsulation, those of transport mode by their own
/// flow.
fn smoke_xfrm_outer_packet_is_routed_by_its_sa() -> TestResult {
    use crate::route::{fib_lookup, route_add, FibRule, Ipv4Net, Route, Scope, TABLE_MAIN};
    in_ns(17, |ns| {
        let aead = alg("rfc4106(gcm(aes))", GCM_KEY, Some(128));
        let mode = XFRM_MODE_TUNNEL;
        let info = sa(IPPROTO_ESP, 0x1700, mode, AF_INET, &O1, &O2, 32, 0);
        let mut enc = [0u8; ENCAP_TMPL_LEN];
        EncapTmpl {
            encap_type: UDP_ENCAP_ESPINUDP,
            sport: 4500,
            dport: 4501,
            oa: [0; 16],
        }
        .write(&mut enc);
        let (mark, mask) = (0x12u32.to_ne_bytes(), 0xffu32.to_ne_bytes());
        let attrs = [
            (XFRMA_ALG_AEAD, &aead[..]),
            (XFRMA_ENCAP, &enc[..]),
            (XFRMA_SET_MARK, &mark[..]),
            (XFRMA_SET_MARK_MASK, &mask[..]),
        ];
        check!(add_sa(ns, &info, &attrs) == 0, "SA with a mark");
        let x = state(ns, &info).ok_or("lookup")?;
        let mut pkt = udp4(A, B, b"marked");
        pkt[1] = 0x10;
        let mut fl = flow4(&pkt).ok_or("flow")?;
        fl.mark = 0x3434;
        let own = Way {
            src: addr(&A),
            oif: 0,
            mark: 0x3434,
            tos: 0x10,
            proto: IPPROTO_UDP,
            sport: 1000,
            dport: 2000,
        };
        check!(Way::of(&fl, &pkt, &[]) == own, "the packet's own route");
        let outer = Way {
            src: addr(&O1),
            mark: 0x3412,
            sport: 4500,
            dport: 4501,
            ..own
        };
        let way = Way::of(&fl, &pkt, &[x]);
        check!(way == outer, "the route of the SA's packets");
        for (table, iface) in [(TABLE_MAIN, "xfrmway0"), (100, "xfrmway1")] {
            route_add(Route {
                net_ns_id: ns,
                dst: Ipv4Net {
                    addr: crate::ipv4::Ipv4Addr([0; 4]),
                    prefix_len: 0,
                },
                gateway: None,
                iface: iface.into(),
                src_hint: None,
                metric: 0,
                scope: Scope::Link,
                table,
                protocol: 4,
            });
        }
        let rule = FibRule {
            table: 100,
            mark: 0x12,
            mask: 0xff,
            ..FibRule::default()
        };
        let added = crate::route::with_rules(ns, |rules| {
            rules.insert(rule, None, false, &mut None, Default::default())
        });
        let dev = |way: &Way| {
            let found = fib_lookup(&way.flow4(ns, O2));
            found.map(|alias| alias.route.iface).unwrap_or_default()
        };
        let devs = (dev(&own), dev(&way));
        crate::route::remove_namespace(ns);
        check!(added.is_ok(), "a rule for the mark");
        check!(
            devs.0 == "xfrmway0" && devs.1 == "xfrmway1",
            "the mark of the SA leads its packets to the rule's table"
        );
        Ok(())
    })
}
kernel_test_in!("net/ipsec", smoke_xfrm_outer_packet_is_routed_by_its_sa);
