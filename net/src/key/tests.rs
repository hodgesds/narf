// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Related Linux source (v7.3-rc4): net/key/af_key.c, net/xfrm/xfrm_algo.c, include/uapi/linux/pfkeyv2.h, include/uapi/linux/ipsec.h, net/xfrm/xfrm_state.c (xfrm_user_policy)
// Linux kernel credits: see LICENSES.md.

//! PF_KEY v2 kernel tests: message validation with Linux's errnos, SAs and
//! policies through PF_KEY seen by `NETLINK_XFRM` and the other way round,
//! `SADB_REGISTER`'s algorithm lists, `SADB_ACQUIRE` / `SADB_EXPIRE` /
//! `SADB_X_NAT_T_NEW_MAPPING` from the xfrm core, dumps under flow
//! control, and `IP_IPSEC_POLICY` socket policies applied to traffic.

use alloc::sync::Arc;
use alloc::vec::Vec;

use narf_kernel_test::{kernel_test_in, TestResult};
use narf_lib::tcb_arena::{TcbArc, TcbWeak};

use super::algs::{self, AALGS, EALGS};
use super::uapi::*;
use super::*;
use crate::xfrm::policy::{policy_check, SpEntry};
use crate::xfrm::selector::flow4;
use crate::xfrm::sock::{
    SockBinding, XfrmSock, IPV6_IPSEC_POLICY, IP_IPSEC_POLICY, IP_XFRM_POLICY,
};
use crate::xfrm::state::{Found, KM_ACQ, KM_ERROR};
use crate::xfrm::uapi::{
    rd_u16, rd_u32, rd_u64, UserTmpl, UserpolicyInfo, UsersaInfo, XfrmId, AF_INET, AF_INET6,
    IPPROTO_AH, IPPROTO_ESP, IPPROTO_UDP, USERPOLICY_INFO_LEN, USERSA_ID_LEN, USER_TMPL_LEN,
    XFRMA_ALG_AUTH_TRUNC, XFRMA_ALG_CRYPT, XFRMA_POLICY_TYPE, XFRMA_TMPL, XFRMNLGRP_ACQUIRE,
    XFRMNLGRP_MIGRATE, XFRMNLGRP_POLICY, XFRMNLGRP_SA, XFRM_MODE_TRANSPORT, XFRM_MODE_TUNNEL,
    XFRM_MSG_ACQUIRE, XFRM_MSG_DELPOLICY, XFRM_MSG_DELSA, XFRM_MSG_FLUSHPOLICY, XFRM_MSG_FLUSHSA,
    XFRM_MSG_GETSA, XFRM_MSG_MIGRATE, XFRM_MSG_NEWPOLICY, XFRM_MSG_NEWSA, XFRM_POLICY_IN,
    XFRM_POLICY_MAX, XFRM_POLICY_OUT, XFRM_POLICY_TYPE_SUB,
};

const NS_BASE: u64 = 0x1f5e_c100_0000;
const A: [u8; 4] = [192, 0, 2, 1];
const B: [u8; 4] = [192, 0, 2, 2];
const O1: [u8; 4] = [198, 51, 100, 1];
const O2: [u8; 4] = [198, 51, 100, 2];
const A6: [u8; 16] = [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
const B6: [u8; 16] = [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2];
/// AES-128-CBC and HMAC-SHA-256 keys (test patterns, not secrets).
const EKEY: &[u8] = &[
    0x40, 0x41, 0x42, 0x43, 0x44, 0x45, 0x46, 0x47, 0x48, 0x49, 0x4a, 0x4b, 0x4c, 0x4d, 0x4e, 0x4f,
];
const AKEY: &[u8] = &[
    0x60, 0x61, 0x62, 0x63, 0x64, 0x65, 0x66, 0x67, 0x68, 0x69, 0x6a, 0x6b, 0x6c, 0x6d, 0x6e, 0x6f,
    0x70, 0x71, 0x72, 0x73, 0x74, 0x75, 0x76, 0x77, 0x78, 0x79, 0x7a, 0x7b, 0x7c, 0x7d, 0x7e, 0x7f,
];
const PID: u32 = 4242;
const NLM_F_ACK: u16 = 4;
const BUF: usize = 212_992;

macro_rules! check {
    ($c:expr, $m:literal) => {
        if !$c {
            return Err($m);
        }
    };
}

type R = core::result::Result<(), &'static str>;

/// Run `f` in a fresh namespace; its PF_KEY sockets and xfrm state go
/// afterwards.
fn in_ns(k: u64, f: impl FnOnce(u64) -> R) -> TestResult {
    let ns = NS_BASE + k;
    crate::xfrm::remove_namespace(ns);
    let r = f(ns);
    for s in socks_in(ns) {
        s.release();
    }
    crate::xfrm::remove_namespace(ns);
    crate::xfrm::CAPTURED.lock().retain(|(n, _, _)| *n != ns);
    match r {
        Ok(()) => TestResult::Pass,
        Err(m) => TestResult::Fail(m),
    }
}

fn sock(ns: u64) -> Arc<PfkeySock> {
    PfkeySock::create(ns, BUF, BUF)
}

// ── PF_KEY message builders ────────────────────────────────────────────

/// An extension: the 4-byte header, `body`, zero padding to 8.
fn ext(ty: u16, body: &[u8]) -> Vec<u8> {
    let mut v = alloc::vec![0u8; 4];
    v.extend_from_slice(body);
    v.resize(v.len().div_ceil(8) * 8, 0);
    let words = (v.len() / 8) as u16;
    v[0..2].copy_from_slice(&words.to_ne_bytes());
    v[2..4].copy_from_slice(&ty.to_ne_bytes());
    v
}

fn pfmsg(ty: u8, satype: u8, seq: u32, exts: &[Vec<u8>]) -> Vec<u8> {
    let mut v = alloc::vec![0u8; 16];
    v[0] = PF_KEY_V2;
    v[1] = ty;
    v[3] = satype;
    v[8..12].copy_from_slice(&seq.to_ne_bytes());
    v[12..16].copy_from_slice(&PID.to_ne_bytes());
    for e in exts {
        v.extend_from_slice(e);
    }
    let words = (v.len() / 8) as u16;
    v[4..6].copy_from_slice(&words.to_ne_bytes());
    v
}

fn sa_ext(spi: u32, auth: u8, encrypt: u8) -> Vec<u8> {
    let mut b = [0u8; 12];
    b[0..4].copy_from_slice(&spi.to_be_bytes());
    b[4] = 32;
    b[6] = auth;
    b[7] = encrypt;
    ext(SADB_EXT_SA, &b)
}

fn addr4(ty: u16, a: [u8; 4], port: u16, prefixlen: u8, proto: u8) -> Vec<u8> {
    let mut b = [0u8; 20];
    b[0] = proto;
    b[1] = prefixlen;
    b[4..6].copy_from_slice(&AF_INET.to_ne_bytes());
    b[6..8].copy_from_slice(&port.to_be_bytes());
    b[8..12].copy_from_slice(&a);
    ext(ty, &b)
}

fn addr6(ty: u16, a: [u8; 16], prefixlen: u8) -> Vec<u8> {
    let mut b = [0u8; 36];
    b[0] = 255;
    b[1] = prefixlen;
    b[4..6].copy_from_slice(&AF_INET6.to_ne_bytes());
    b[12..28].copy_from_slice(&a);
    ext(ty, &b)
}

fn key_ext(ty: u16, key: &[u8]) -> Vec<u8> {
    let mut b = alloc::vec![0u8; 4];
    b[0..2].copy_from_slice(&((key.len() * 8) as u16).to_ne_bytes());
    b.extend_from_slice(key);
    ext(ty, &b)
}

fn sa2_ext(mode: u8, reqid: u32) -> Vec<u8> {
    let mut b = [0u8; 12];
    b[0] = mode;
    b[8..12].copy_from_slice(&reqid.to_ne_bytes());
    ext(SADB_X_EXT_SA2, &b)
}

fn lifetime_ext(ty: u16, add: u64) -> Vec<u8> {
    let mut b = [0u8; 28];
    b[12..20].copy_from_slice(&add.to_ne_bytes());
    ext(ty, &b)
}

fn spirange_ext(min: u32, max: u32) -> Vec<u8> {
    let mut b = [0u8; 12];
    b[0..4].copy_from_slice(&min.to_ne_bytes());
    b[4..8].copy_from_slice(&max.to_ne_bytes());
    ext(SADB_EXT_SPIRANGE, &b)
}

/// A `sadb_x_ipsecrequest`; tunnel endpoints as IPv4 `sockaddr_in`s.
fn ipsecreq(
    proto: u8,
    mode: u8,
    level: u8,
    reqid: u32,
    tunnel: Option<([u8; 4], [u8; 4])>,
) -> Vec<u8> {
    let mut v = alloc::vec![0u8; 16];
    v[2..4].copy_from_slice(&u16::from(proto).to_ne_bytes());
    v[4] = mode;
    v[5] = level;
    v[8..12].copy_from_slice(&reqid.to_ne_bytes());
    if let Some((s, d)) = tunnel {
        for a in [s, d] {
            let mut sa = [0u8; 16];
            sa[0..2].copy_from_slice(&AF_INET.to_ne_bytes());
            sa[4..8].copy_from_slice(&a);
            v.extend_from_slice(&sa);
        }
    }
    let l = v.len() as u16;
    v[0..2].copy_from_slice(&l.to_ne_bytes());
    v
}

/// A `sadb_x_policy` with its requests (also the `IP_IPSEC_POLICY` value).
fn policy_ext(ptype: u16, dir: u8, id: u32, reqs: &[Vec<u8>]) -> Vec<u8> {
    let mut b = alloc::vec![0u8; 12];
    b[0..2].copy_from_slice(&ptype.to_ne_bytes());
    b[2] = dir;
    b[4..8].copy_from_slice(&id.to_ne_bytes());
    for r in reqs {
        b.extend_from_slice(r);
    }
    ext(SADB_X_EXT_POLICY, &b)
}

/// An ESP SA A → B (SPI `spi`) with AES-CBC and HMAC-SHA-256.
fn esp_sa(ty: u8, seq: u32, spi: u32, src: [u8; 4], dst: [u8; 4], mode: u8) -> Vec<u8> {
    pfmsg(
        ty,
        SADB_SATYPE_ESP,
        seq,
        &[
            sa_ext(spi, SADB_X_AALG_SHA2_256HMAC, SADB_X_EALG_AESCBC),
            addr4(SADB_EXT_ADDRESS_SRC, src, 0, 32, 255),
            addr4(SADB_EXT_ADDRESS_DST, dst, 0, 32, 255),
            key_ext(SADB_EXT_KEY_AUTH, AKEY),
            key_ext(SADB_EXT_KEY_ENCRYPT, EKEY),
            sa2_ext(mode, 0),
        ],
    )
}

fn send(sk: &Arc<PfkeySock>, m: &[u8]) -> Result<usize, i32> {
    sk.sendmsg(m, 0)
}

/// Everything queued on `sk`.
fn drain(sk: &Arc<PfkeySock>) -> Vec<Vec<u8>> {
    let mut out = Vec::new();
    let mut buf = alloc::vec![0u8; 8192];
    while let Ok((n, _)) = sk.recv(&mut buf, MSG_DONTWAIT) {
        out.push(buf[..n].to_vec());
    }
    out
}

/// Send `m` and return the answer to it: the errno of a header-only error
/// reply, else 0.
fn errno_of(sk: &Arc<PfkeySock>, m: &[u8]) -> Result<u8, &'static str> {
    send(sk, m).map_err(|_| "sendmsg refused a well-formed header")?;
    let r = drain(sk);
    Ok(r.iter().map(|m| m[2]).find(|e| *e != 0).unwrap_or(0))
}

/// The extension of type `ty` in a received message.
fn find_ext(m: &[u8], ty: u16) -> Option<&[u8]> {
    let mut off = SADB_MSG_LEN;
    while off + 4 <= m.len() {
        let l = usize::from(rd_u16(m, off)) * 8;
        if l == 0 || off + l > m.len() {
            return None;
        }
        if rd_u16(m, off + 2) == ty {
            return Some(&m[off..off + l]);
        }
        off += l;
    }
    None
}

fn captured(ns: u64, group: u32, ty: u16) -> bool {
    crate::xfrm::CAPTURED
        .lock()
        .iter()
        .any(|(n, g, m)| *n == ns && *g == group && rd_u16(m, 4) == ty)
}

// ── NETLINK_XFRM helpers ───────────────────────────────────────────────

fn nlmsg(ty: u16, flags: u16, payload: &[u8], attrs: &[(u16, &[u8])]) -> Vec<u8> {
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

/// A netlink request's errno (0 for an ack, -1 for no ack).
fn nl(ns: u64, m: &[u8]) -> (i32, Vec<Vec<u8>>) {
    let r = crate::xfrm::netlink::handle(ns, true, 777, m);
    let e = r
        .iter()
        .rev()
        .find(|m| rd_u16(m, 4) == 2)
        .map_or(-1, |m| -(rd_u32(m, 16) as i32));
    (e, r)
}

/// `struct xfrm_algo` (or `xfrm_algo_auth` with `trunc`).
fn nl_alg(name: &str, key: &[u8], trunc: Option<u32>) -> Vec<u8> {
    let mut v = alloc::vec![0u8; 64];
    v[..name.len()].copy_from_slice(name.as_bytes());
    v.extend_from_slice(&((key.len() * 8) as u32).to_ne_bytes());
    if let Some(t) = trunc {
        v.extend_from_slice(&t.to_ne_bytes());
    }
    v.extend_from_slice(key);
    v
}

fn xaddr(a: &[u8]) -> [u8; 16] {
    let mut x = [0u8; 16];
    x[..a.len()].copy_from_slice(a);
    x
}

/// An ESP SA added over netlink.
fn nl_add_sa(ns: u64, spi: u32, src: [u8; 4], dst: [u8; 4]) -> i32 {
    let info = UsersaInfo {
        id: XfrmId {
            daddr: xaddr(&dst),
            spi,
            proto: IPPROTO_ESP,
        },
        saddr: xaddr(&src),
        family: AF_INET,
        mode: XFRM_MODE_TRANSPORT,
        reqid: 7,
        replay_window: 32,
        ..Default::default()
    };
    let crypt = nl_alg("cbc(aes)", EKEY, None);
    let auth = nl_alg("hmac(sha256)", AKEY, Some(128));
    nl(
        ns,
        &nlmsg(
            XFRM_MSG_NEWSA,
            NLM_F_ACK,
            &info.to_vec(),
            &[(XFRMA_ALG_CRYPT, &crypt), (XFRMA_ALG_AUTH_TRUNC, &auth)],
        ),
    )
    .0
}

// ── validation ─────────────────────────────────────────────────────────

/// `pfkey_get_base_msg` fails `sendmsg` itself; every later problem is an
/// error reply carrying the errno, and `sendmsg` succeeds.
fn smoke_pfkey_header_and_extension_validation() -> TestResult {
    in_ns(1, |ns| {
        let sk = sock(ns);
        let reg = pfmsg(SADB_REGISTER, SADB_SATYPE_UNSPEC, 1, &[]);
        check!(send(&sk, &reg[..8]) == Err(EMSGSIZE), "short header");
        let mut m = reg.clone();
        m[0] = 1;
        check!(send(&sk, &m) == Err(EINVAL), "version 1");
        let mut m = reg.clone();
        m[1] = SADB_RESERVED;
        check!(send(&sk, &m) == Err(EINVAL), "type 0");
        m[1] = SADB_MAX + 1;
        check!(send(&sk, &m) == Err(EINVAL), "type past SADB_MAX");
        let mut m = reg.clone();
        m[6] = 1;
        check!(send(&sk, &m) == Err(EINVAL), "reserved set");
        let mut m = reg.clone();
        m[4] = 3;
        check!(send(&sk, &m) == Err(EMSGSIZE), "length disagrees");
        check!(sk.sendmsg(&reg, MSG_OOB) == Err(EOPNOTSUPP), "MSG_OOB");
        let small = PfkeySock::create(ns, BUF, 64);
        let big = pfmsg(SADB_REGISTER, 0, 1, &[ext(40, &[0; 28])]);
        check!(send(&small, &big) == Err(EMSGSIZE), "over sndbuf - 32");
        check!(drain(&sk).is_empty(), "no reply to a refused header");

        // Extension errors come back as replies.
        let mut buf = [0u8; 64];
        let mut m = reg.clone();
        m.extend_from_slice(&[0, 0, 1, 0, 0, 0, 0, 0]);
        m[4] = 3;
        check!(send(&sk, &m) == Ok(24), "sendmsg returns the length");
        let r = sk.recv(&mut buf, 0);
        check!(r == Ok((16, 16)), "one header-only reply");
        check!(
            buf[1] == SADB_REGISTER && buf[2] == EINVAL as u8 && rd_u16(&buf, 4) == 2,
            "error reply echoes the type with sadb_msg_errno"
        );
        check!(
            rd_u32(&buf, 8) == 1 && rd_u32(&buf, 12) == PID,
            "seq and pid echoed"
        );
        let over = {
            let mut e = ext(SADB_EXT_SA, &[0; 12]);
            e[0] = 3;
            e
        };
        check!(
            errno_of(&sk, &pfmsg(SADB_GET, SADB_SATYPE_ESP, 1, &[over]))? == EINVAL as u8,
            "extension past the message"
        );
        let mut tail = reg.clone();
        tail.extend_from_slice(&[0u8; 2]);
        check!(
            errno_of(&sk, &tail)? == EINVAL as u8,
            "fewer than 4 bytes of extension"
        );
        let dup = pfmsg(
            SADB_GET,
            SADB_SATYPE_ESP,
            1,
            &[sa_ext(1, 0, 0), sa_ext(2, 0, 0)],
        );
        check!(errno_of(&sk, &dup)? == EINVAL as u8, "duplicate extension");
        let short_sa = pfmsg(SADB_GET, SADB_SATYPE_ESP, 1, &[ext(SADB_EXT_SA, &[0; 4])]);
        check!(
            errno_of(&sk, &short_sa)? == EINVAL as u8,
            "SA shorter than its minimum"
        );
        let mut unix = addr4(SADB_EXT_ADDRESS_SRC, A, 0, 32, 0);
        unix[8..10].copy_from_slice(&1u16.to_ne_bytes());
        check!(
            errno_of(&sk, &pfmsg(SADB_GET, SADB_SATYPE_ESP, 1, &[unix]))? == EINVAL as u8,
            "AF_UNIX address"
        );
        let wide = addr4(SADB_EXT_ADDRESS_DST, A, 0, 33, 0);
        check!(
            errno_of(&sk, &pfmsg(SADB_GET, SADB_SATYPE_ESP, 1, &[wide]))? == EINVAL as u8,
            "IPv4 prefix 33"
        );
        let v6_as_v4 = {
            let mut e = addr6(SADB_EXT_ADDRESS_DST, B6, 128);
            e[8..10].copy_from_slice(&AF_INET.to_ne_bytes());
            e
        };
        check!(
            errno_of(&sk, &pfmsg(SADB_GET, SADB_SATYPE_ESP, 1, &[v6_as_v4]))? == EINVAL as u8,
            "sockaddr_in in an IPv6-sized extension"
        );
        let mut key = key_ext(SADB_EXT_KEY_AUTH, AKEY);
        key[4..6].copy_from_slice(&512u16.to_ne_bytes());
        check!(
            errno_of(&sk, &pfmsg(SADB_GET, SADB_SATYPE_ESP, 1, &[key]))? == EINVAL as u8,
            "key bits past the extension"
        );
        let mut ctx = ext(SADB_X_EXT_SEC_CTX, &[1, 1, 9, 0, b'x', 0, 0, 0]);
        ctx[6..8].copy_from_slice(&40u16.to_ne_bytes());
        check!(
            errno_of(&sk, &pfmsg(SADB_GET, SADB_SATYPE_ESP, 1, &[ctx]))? == EINVAL as u8,
            "security context length mismatch"
        );
        check!(
            errno_of(
                &sk,
                &pfmsg(SADB_GET, SADB_SATYPE_ESP, 1, &[ext(0, &[0; 4])])
            )? == EINVAL as u8,
            "extension type 0"
        );
        // Types past SADB_EXT_MAX are skipped.
        let r = {
            send(&sk, &pfmsg(SADB_REGISTER, 0, 1, &[ext(40, &[0; 4])])).map_err(|_| "send")?;
            drain(&sk)
        };
        check!(
            r.len() == 1 && r[0][2] == 0 && r[0][1] == SADB_REGISTER,
            "unknown extension types are ignored"
        );
        // recvmsg.
        check!(
            sk.recv(&mut buf, MSG_DONTWAIT) == Err(EAGAIN),
            "empty queue"
        );
        check!(sk.recv(&mut buf, MSG_OOB) == Err(EINVAL), "recv MSG_OOB");
        send(&sk, &reg).map_err(|_| "register")?;
        let mut tiny = [0u8; 8];
        let (n, full) = sk.recv(&mut tiny, MSG_PEEK).map_err(|_| "peek")?;
        check!(n == 8 && full > 8, "truncated peek reports the full length");
        check!(sk.inq() == full, "the peeked message stays queued");
        drain(&sk);
        Ok(())
    })
}
kernel_test_in!("net/ipsec", smoke_pfkey_header_and_extension_validation);

/// The handlers' own errnos.
fn smoke_pfkey_handler_errnos() -> TestResult {
    in_ns(2, |ns| {
        let sk = sock(ns);
        let e = |m: Vec<u8>| errno_of(&sk, &m);
        check!(
            e(pfmsg(SADB_EXPIRE, 3, 1, &[]))? == EOPNOTSUPP as u8,
            "SADB_EXPIRE"
        );
        check!(
            e(pfmsg(SADB_X_PCHANGE, 0, 1, &[]))? == EOPNOTSUPP as u8,
            "X_PCHANGE"
        );
        check!(
            e(pfmsg(SADB_X_SPDACQUIRE, 0, 1, &[]))? == EOPNOTSUPP as u8,
            "X_SPDACQUIRE"
        );
        check!(
            e(pfmsg(SADB_X_NAT_T_NEW_MAPPING, 3, 1, &[]))? == EOPNOTSUPP as u8,
            "X_NAT_T_NEW_MAPPING"
        );
        check!(
            e(pfmsg(SADB_X_MIGRATE, 3, 1, &[]))? == EINVAL as u8,
            "X_MIGRATE without addresses"
        );
        check!(
            e(pfmsg(SADB_ACQUIRE, 3, 1, &[sa_ext(1, 0, 0)]))? == EOPNOTSUPP as u8,
            "ACQUIRE with extensions"
        );
        check!(
            e(pfmsg(SADB_ACQUIRE, 3, 0, &[]))? == 0,
            "ACQUIRE without a sequence"
        );
        check!(
            e(pfmsg(SADB_REGISTER, 10, 1, &[]))? == EINVAL as u8,
            "REGISTER satype 10"
        );
        check!(e(pfmsg(SADB_REGISTER, 3, 1, &[]))? == 0, "REGISTER ESP");
        check!(
            e(pfmsg(SADB_REGISTER, 3, 1, &[]))? == EEXIST as u8,
            "REGISTER ESP twice"
        );
        check!(sk.registered() == 1 << 3, "ESP bit");
        check!(
            e(pfmsg(SADB_X_PROMISC, 2, 1, &[]))? == EINVAL as u8,
            "PROMISC 2"
        );
        // SADB_ADD.
        let good = esp_sa(SADB_ADD, 1, 0x100, A, B, IPSEC_MODE_TRANSPORT);
        let mut no_key = good.clone();
        no_key.truncate(16 + 16 + 24 + 24 + 40);
        let words = (no_key.len() / 8) as u16;
        no_key[4..6].copy_from_slice(&words.to_ne_bytes());
        check!(e(no_key)? == EINVAL as u8, "ESP without KEY_ENCRYPT");
        let base = |sa: Vec<u8>, extra: &[Vec<u8>], satype: u8| {
            let mut x = alloc::vec![
                sa,
                addr4(SADB_EXT_ADDRESS_SRC, A, 0, 32, 0),
                addr4(SADB_EXT_ADDRESS_DST, B, 0, 32, 0),
                key_ext(SADB_EXT_KEY_AUTH, AKEY),
                key_ext(SADB_EXT_KEY_ENCRYPT, EKEY),
            ];
            x.extend_from_slice(extra);
            pfmsg(SADB_ADD, satype, 1, &x)
        };
        check!(
            e(base(sa_ext(0x101, 4, 12), &[], 3))? == ENOSYS as u8,
            "unknown auth id"
        );
        check!(
            e(base(sa_ext(0x101, 252, 12), &[], 3))? == EINVAL as u8,
            "auth past MAX"
        );
        check!(
            e(base(sa_ext(0x101, 5, 254), &[], 3))? == EINVAL as u8,
            "encrypt past MAX"
        );
        check!(
            e(base(sa_ext(0x101, 5, 0), &[], 3))? == EINVAL as u8,
            "ESP without a cipher"
        );
        check!(
            e(base(sa_ext(0x101, 5, 12), &[], 5))? == EINVAL as u8,
            "satype RSVP"
        );
        check!(
            e(base(
                sa_ext(0x101, 5, 12),
                &[lifetime_ext(SADB_EXT_LIFETIME_HARD, 10)],
                3
            ))? == EINVAL as u8,
            "HARD without SOFT"
        );
        check!(
            e(base(sa_ext(0x101, 5, 12), &[sa2_ext(4, 0)], 3))? == EINVAL as u8,
            "IPTFS mode"
        );
        let mut mixed = base(sa_ext(0x101, 5, 12), &[], 3);
        let a6 = addr6(SADB_EXT_ADDRESS_DST, B6, 128);
        mixed.truncate(16 + 16 + 24);
        mixed.extend_from_slice(&a6);
        let words = (mixed.len() / 8) as u16;
        mixed[4..6].copy_from_slice(&words.to_ne_bytes());
        check!(
            e(mixed)? == EINVAL as u8,
            "source and destination families differ"
        );
        check!(e(good.clone())? == 0, "ADD");
        check!(e(good)? == EEXIST as u8, "second ADD is -EEXIST");
        // GET / DELETE.
        let id = |ty: u8, spi: u32| {
            pfmsg(
                ty,
                SADB_SATYPE_ESP,
                1,
                &[
                    sa_ext(spi, 0, 0),
                    addr4(SADB_EXT_ADDRESS_SRC, A, 0, 32, 0),
                    addr4(SADB_EXT_ADDRESS_DST, B, 0, 32, 0),
                ],
            )
        };
        check!(e(id(SADB_GET, 0x999))? == ESRCH as u8, "GET of no SA");
        check!(e(id(SADB_DELETE, 0x999))? == ESRCH as u8, "DELETE of no SA");
        check!(
            e(pfmsg(
                SADB_GET,
                3,
                1,
                &[addr4(SADB_EXT_ADDRESS_DST, B, 0, 32, 0)]
            ))? == EINVAL as u8,
            "GET without an SA extension"
        );
        // GETSPI.
        let spi = |satype: u8, range: Option<(u32, u32)>| {
            let mut x = alloc::vec![
                addr4(SADB_EXT_ADDRESS_SRC, A, 0, 32, 0),
                addr4(SADB_EXT_ADDRESS_DST, B, 0, 32, 0),
            ];
            if let Some((lo, hi)) = range {
                x.push(spirange_ext(lo, hi));
            }
            pfmsg(SADB_GETSPI, satype, 0, &x)
        };
        check!(e(spi(0, None))? == EINVAL as u8, "GETSPI of any protocol");
        check!(
            e(spi(SADB_X_SATYPE_IPCOMP, None))? == EINVAL as u8,
            "IPComp CPI range past 16 bits"
        );
        check!(
            e(spi(3, Some((0x500, 0x400))))? == EINVAL as u8,
            "min above max"
        );
        check!(
            e(pfmsg(SADB_GETSPI, 3, 0, &[]))? == EINVAL as u8,
            "GETSPI without addresses"
        );
        // DUMP / FLUSH.
        check!(
            e(pfmsg(SADB_DUMP, 5, 1, &[]))? == EINVAL as u8,
            "DUMP of RSVP"
        );
        check!(
            e(pfmsg(SADB_FLUSH, 7, 1, &[]))? == EINVAL as u8,
            "FLUSH of RIPv2"
        );
        let mut f = [0u8; 36];
        f[34] = 129;
        check!(
            e(pfmsg(SADB_DUMP, 3, 1, &[ext(SADB_X_EXT_FILTER, &f)]))? == EINVAL as u8,
            "filter prefix past 128"
        );
        check!(
            e(pfmsg(SADB_X_SPDDUMP, 0, 1, &[]))? == ENOENT as u8,
            "SPDDUMP of nothing"
        );
        // SPD.
        let pol = |ptype: u16, dir: u8, reqs: &[Vec<u8>]| {
            pfmsg(
                SADB_X_SPDADD,
                0,
                1,
                &[
                    addr4(SADB_EXT_ADDRESS_SRC, A, 0, 32, 255),
                    addr4(SADB_EXT_ADDRESS_DST, B, 0, 32, 255),
                    policy_ext(ptype, dir, 0, reqs),
                ],
            )
        };
        let esp_t = ipsecreq(
            IPPROTO_ESP,
            IPSEC_MODE_TRANSPORT,
            IPSEC_LEVEL_REQUIRE,
            0,
            None,
        );
        check!(e(pol(2, 0, &[]))? == EINVAL as u8, "direction 0");
        check!(e(pol(2, 4, &[]))? == EINVAL as u8, "direction 4");
        check!(e(pol(3, 2, &[]))? == EINVAL as u8, "ENTRUST");
        let mut short = esp_t.clone();
        short[0..2].copy_from_slice(&8u16.to_ne_bytes());
        check!(
            e(pol(2, 2, &[short]))? == EINVAL as u8,
            "request shorter than 16"
        );
        let mut m0 = esp_t.clone();
        m0[4] = 0;
        check!(e(pol(2, 2, &[m0]))? == EINVAL as u8, "request mode 0");
        let tcp = ipsecreq(6, IPSEC_MODE_TRANSPORT, IPSEC_LEVEL_REQUIRE, 0, None);
        check!(
            e(pol(2, 2, &[tcp]))? == EINVAL as u8,
            "request protocol TCP"
        );
        let bare_tunnel = ipsecreq(IPPROTO_ESP, IPSEC_MODE_TUNNEL, IPSEC_LEVEL_REQUIRE, 0, None);
        check!(
            e(pol(2, 2, &[bare_tunnel]))? == EINVAL as u8,
            "tunnel without endpoints"
        );
        let use_tunnel = ipsecreq(
            IPPROTO_ESP,
            IPSEC_MODE_TUNNEL,
            IPSEC_LEVEL_USE,
            0,
            Some((O1, O2)),
        );
        check!(
            e(pol(2, 2, core::slice::from_ref(&use_tunnel)))? == EINVAL as u8,
            "optional outbound tunnel"
        );
        check!(e(pol(2, 1, &[use_tunnel]))? == 0, "optional inbound tunnel");
        let seven: Vec<Vec<u8>> = (0..7).map(|_| esp_t.clone()).collect();
        check!(e(pol(2, 2, &seven))? == ELOOP as u8, "seven templates");
        check!(e(pol(2, 2, core::slice::from_ref(&esp_t)))? == 0, "SPDADD");
        check!(e(pol(2, 2, &[esp_t]))? == EEXIST as u8, "SPDADD twice");
        let get = |ty: u8, id: u32| pfmsg(ty, 0, 1, &[policy_ext(0, 0, id, &[])]);
        check!(
            e(get(SADB_X_SPDGET, 3))? == EINVAL as u8,
            "SPDGET of direction 3"
        );
        check!(
            e(get(SADB_X_SPDGET, 0x7ff9))? == ENOENT as u8,
            "SPDGET of no policy"
        );
        check!(
            e(pfmsg(SADB_X_SPDGET, 0, 1, &[]))? == EINVAL as u8,
            "SPDGET without a policy"
        );
        let del = pfmsg(
            SADB_X_SPDDELETE,
            0,
            1,
            &[
                addr4(SADB_EXT_ADDRESS_SRC, A, 0, 24, 255),
                addr4(SADB_EXT_ADDRESS_DST, B, 0, 32, 255),
                policy_ext(2, 2, 0, &[]),
            ],
        );
        check!(e(del)? == ENOENT as u8, "SPDDELETE of another selector");
        Ok(())
    })
}
kernel_test_in!("net/ipsec", smoke_pfkey_handler_errnos);

/// `SADB_REGISTER` answers every registered socket with the available
/// algorithms in Linux's table order.
fn smoke_pfkey_register_supported() -> TestResult {
    in_ns(3, |ns| {
        let one = sock(ns);
        let two = sock(ns);
        let quiet = sock(ns);
        send(&two, &pfmsg(SADB_REGISTER, SADB_SATYPE_AH, 1, &[])).map_err(|_| "register AH")?;
        check!(drain(&two).len() == 1, "AH registration answered");
        send(&one, &pfmsg(SADB_REGISTER, SADB_SATYPE_ESP, 77, &[])).map_err(|_| "register ESP")?;
        let r = drain(&one);
        check!(r.len() == 1, "one reply");
        let m = &r[0];
        check!(
            m[0] == PF_KEY_V2 && m[1] == SADB_REGISTER && m[2] == 0 && m[3] == SADB_SATYPE_ESP,
            "reply header"
        );
        check!(rd_u32(m, 8) == 77 && rd_u32(m, 12) == PID, "seq and pid");
        check!(usize::from(rd_u16(m, 4)) * 8 == m.len(), "sadb_msg_len");
        for (ty, table) in [
            (SADB_EXT_SUPPORTED_AUTH, AALGS),
            (SADB_EXT_SUPPORTED_ENCRYPT, EALGS),
        ] {
            let want: Vec<[u8; 8]> = table
                .iter()
                .filter(|a| a.supported && algs::available(a))
                .map(algs::sadb_alg)
                .collect();
            let e = find_ext(m, ty).ok_or("supported extension")?;
            let got: Vec<[u8; 8]> = e[8..]
                .chunks_exact(8)
                .map(|c| {
                    let mut b = [0u8; 8];
                    b.copy_from_slice(c);
                    b
                })
                .collect();
            check!(got == want, "algorithms in table order");
        }
        let auth = find_ext(m, SADB_EXT_SUPPORTED_AUTH).ok_or("auth")?;
        let has = |e: &[u8], id: u8, iv: u8, min: u16, max: u16| {
            e[8..]
                .chunks_exact(8)
                .any(|c| c[0] == id && c[1] == iv && rd_u16(c, 2) == min && rd_u16(c, 4) == max)
        };
        check!(
            has(auth, SADB_X_AALG_SHA2_256HMAC, 0, 256, 256),
            "hmac(sha256)"
        );
        check!(has(auth, SADB_AALG_SHA1HMAC, 0, 160, 160), "hmac(sha1)");
        check!(has(auth, SADB_X_AALG_NULL, 0, 0, 0), "null digest");
        check!(
            !auth[8..].chunks_exact(8).any(|c| c[0] == 0),
            "cmac(aes) has no PF_KEY id"
        );
        let enc = find_ext(m, SADB_EXT_SUPPORTED_ENCRYPT).ok_or("encrypt")?;
        check!(has(enc, SADB_X_EALG_AESCBC, 8, 128, 256), "cbc(aes)");
        check!(has(enc, SADB_EALG_NULL, 0, 0, 0), "null cipher");
        check!(
            !enc[8..]
                .chunks_exact(8)
                .any(|c| c[0] == SADB_X_EALG_AES_GCM_ICV16),
            "no AEAD through PF_KEY"
        );
        check!(
            drain(&two).len() == 1,
            "other registered sockets get a copy"
        );
        check!(drain(&quiet).is_empty(), "unregistered sockets do not");
        Ok(())
    })
}
kernel_test_in!("net/ipsec", smoke_pfkey_register_supported);

// ── SAs ────────────────────────────────────────────────────────────────

/// ADD / GET / DUMP / DELETE / FLUSH through PF_KEY reach netlink, and
/// netlink's SA changes reach PF_KEY sockets.
fn smoke_pfkey_sa_round_trip() -> TestResult {
    in_ns(4, |ns| {
        let sk = sock(ns);
        let other = sock(ns);
        let n = crate::xfrm::net(ns);
        send(&sk, &esp_sa(SADB_ADD, 5, 0x1001, A, B, IPSEC_MODE_TUNNEL)).map_err(|_| "ADD")?;
        let r = drain(&sk);
        check!(
            r.len() == 1 && r[0][1] == SADB_ADD && r[0][2] == 0,
            "ADD is broadcast back"
        );
        check!(
            rd_u32(&r[0], 8) == 5 && rd_u32(&r[0], 12) == PID,
            "with the request's seq / pid"
        );
        check!(drain(&other).len() == 1, "and to every other socket");
        let x = n
            .state_lookup(&xaddr(&B), 0x1001, IPPROTO_ESP, AF_INET, 0)
            .ok_or("SA in the SAD")?;
        check!(
            x.is_valid() && x.mode == XFRM_MODE_TUNNEL,
            "valid tunnel SA"
        );
        check!(
            x.auth
                .as_ref()
                .is_some_and(|a| a.name == "hmac(sha256)" && a.icv_bits == 96),
            "hmac(sha256) with Linux's 96-bit ICV"
        );
        check!(
            captured(ns, XFRMNLGRP_SA, XFRM_MSG_NEWSA),
            "NEWSA multicast"
        );
        // NETLINK_XFRM sees it.
        let mut id = [0u8; USERSA_ID_LEN];
        crate::xfrm::uapi::UsersaId {
            daddr: xaddr(&B),
            spi: 0x1001,
            family: AF_INET,
            proto: IPPROTO_ESP,
        }
        .write(&mut id);
        let (_, g) = nl(ns, &nlmsg(XFRM_MSG_GETSA, 0, &id, &[]));
        check!(
            g.len() == 1 && rd_u16(&g[0], 4) == XFRM_MSG_NEWSA,
            "netlink GETSA"
        );
        // GET returns the SA with its keys.
        let get = pfmsg(
            SADB_GET,
            SADB_SATYPE_ESP,
            9,
            &[
                sa_ext(0x1001, 0, 0),
                addr4(SADB_EXT_ADDRESS_SRC, A, 0, 32, 0),
                addr4(SADB_EXT_ADDRESS_DST, B, 0, 32, 0),
            ],
        );
        send(&sk, &get).map_err(|_| "GET")?;
        let r = drain(&sk);
        check!(
            r.len() == 1 && r[0][1] == SADB_GET && rd_u32(&r[0], 8) == 9,
            "GET reply"
        );
        check!(drain(&other).is_empty(), "GET answers the sender only");
        let m = &r[0];
        let sa = find_ext(m, SADB_EXT_SA).ok_or("SA")?;
        check!(
            u32::from_be_bytes([sa[4], sa[5], sa[6], sa[7]]) == 0x1001
                && sa[9] == SADB_SASTATE_MATURE
                && sa[10] == SADB_X_AALG_SHA2_256HMAC
                && sa[11] == SADB_X_EALG_AESCBC,
            "SA extension"
        );
        let ka = find_ext(m, SADB_EXT_KEY_AUTH).ok_or("KEY_AUTH")?;
        check!(rd_u16(ka, 4) == 256 && &ka[8..40] == AKEY, "auth key");
        let ke = find_ext(m, SADB_EXT_KEY_ENCRYPT).ok_or("KEY_ENCRYPT")?;
        check!(rd_u16(ke, 4) == 128 && &ke[8..24] == EKEY, "cipher key");
        let sa2 = find_ext(m, SADB_X_EXT_SA2).ok_or("SA2")?;
        check!(sa2[4] == IPSEC_MODE_TUNNEL, "SA2 mode");
        let dst = find_ext(m, SADB_EXT_ADDRESS_DST).ok_or("DST")?;
        check!(dst[5] == 32 && dst[12..16] == B, "destination");
        check!(
            find_ext(m, SADB_EXT_LIFETIME_HARD).is_some(),
            "hard lifetime"
        );
        // A netlink SA shows up on PF_KEY sockets, keys included.
        check!(nl_add_sa(ns, 0x2002, B, A) == 0, "netlink NEWSA");
        let r = drain(&other);
        check!(
            r.len() == 1 && r[0][1] == SADB_ADD,
            "SADB_ADD for a netlink SA"
        );
        check!(
            find_ext(&r[0], SADB_EXT_KEY_ENCRYPT).is_some_and(|k| &k[8..24] == EKEY),
            "with its key"
        );
        check!(
            find_ext(&r[0], SADB_EXT_SA).is_some_and(|s| s[10] == SADB_X_AALG_SHA2_256HMAC),
            "and its PF_KEY algorithm id"
        );
        drain(&sk);
        // DUMP: newest first, numbered, the last with sequence 0.
        send(&sk, &pfmsg(SADB_DUMP, SADB_SATYPE_ESP, 3, &[])).map_err(|_| "DUMP")?;
        let d = drain(&sk);
        check!(d.len() == 2, "two SAs dumped");
        check!(
            d.iter()
                .all(|m| m[1] == SADB_DUMP && m[2] == 0 && rd_u32(m, 12) == PID),
            "dump headers"
        );
        check!(
            rd_u32(&d[0], 8) == 1 && rd_u32(&d[1], 8) == 0,
            "dump numbering"
        );
        let spi = |m: &[u8]| {
            find_ext(m, SADB_EXT_SA).map(|s| u32::from_be_bytes([s[4], s[5], s[6], s[7]]))
        };
        check!(
            spi(&d[0]) == Some(0x2002) && spi(&d[1]) == Some(0x1001),
            "newest first"
        );
        // A filter on the destination prefix.
        let mut f = [0u8; 36];
        f[16..20].copy_from_slice(&A);
        f[32..34].copy_from_slice(&AF_INET.to_ne_bytes());
        f[35] = 32;
        send(&sk, &pfmsg(SADB_DUMP, 0, 3, &[ext(SADB_X_EXT_FILTER, &f)])).map_err(|_| "filter")?;
        let d = drain(&sk);
        check!(d.len() == 1 && spi(&d[0]) == Some(0x2002), "filtered dump");
        // DELETE reaches netlink.
        let del = pfmsg(
            SADB_DELETE,
            SADB_SATYPE_ESP,
            11,
            &[
                sa_ext(0x1001, 0, 0),
                addr4(SADB_EXT_ADDRESS_SRC, A, 0, 32, 0),
                addr4(SADB_EXT_ADDRESS_DST, B, 0, 32, 0),
            ],
        );
        send(&sk, &del).map_err(|_| "DELETE")?;
        let r = drain(&sk);
        check!(
            r.len() == 1 && r[0][1] == SADB_DELETE,
            "SADB_DELETE broadcast"
        );
        check!(x.km_state() == crate::xfrm::state::KM_DEAD, "SA dead");
        check!(
            captured(ns, XFRMNLGRP_SA, XFRM_MSG_DELSA),
            "DELSA multicast"
        );
        // A netlink DELSA is SADB_DELETE.
        drain(&other);
        let mut id2 = [0u8; USERSA_ID_LEN];
        crate::xfrm::uapi::UsersaId {
            daddr: xaddr(&A),
            spi: 0x2002,
            family: AF_INET,
            proto: IPPROTO_ESP,
        }
        .write(&mut id2);
        check!(
            nl(ns, &nlmsg(XFRM_MSG_DELSA, NLM_F_ACK, &id2, &[])).0 == 0,
            "netlink DELSA"
        );
        check!(
            drain(&other).iter().any(|m| m[1] == SADB_DELETE),
            "SADB_DELETE for a netlink delete"
        );
        // FLUSH: an answer to the sender, then SADB_FLUSH to everyone.
        send(
            &sk,
            &esp_sa(SADB_ADD, 1, 0x3003, A, B, IPSEC_MODE_TRANSPORT),
        )
        .map_err(|_| "ADD 3")?;
        drain(&sk);
        drain(&other);
        send(&sk, &pfmsg(SADB_FLUSH, SADB_SATYPE_UNSPEC, 12, &[])).map_err(|_| "FLUSH")?;
        let r = drain(&sk);
        check!(
            r.len() == 2 && r.iter().all(|m| m[1] == SADB_FLUSH && m.len() == 16),
            "flush answer and notification"
        );
        check!(drain(&other).len() == 1, "notification to the other socket");
        check!(n.states().is_empty(), "SAD empty");
        check!(
            captured(ns, XFRMNLGRP_SA, XFRM_MSG_FLUSHSA),
            "FLUSHSA multicast"
        );
        send(&sk, &pfmsg(SADB_FLUSH, SADB_SATYPE_UNSPEC, 13, &[])).map_err(|_| "FLUSH 2")?;
        check!(
            drain(&sk).len() == 1 && drain(&other).is_empty(),
            "empty flush is quiet"
        );
        // A netlink flush reaches PF_KEY.
        send(
            &sk,
            &esp_sa(SADB_ADD, 1, 0x4004, A, B, IPSEC_MODE_TRANSPORT),
        )
        .map_err(|_| "ADD 4")?;
        drain(&other);
        let fl = nlmsg(XFRM_MSG_FLUSHSA, NLM_F_ACK, &[IPPROTO_ESP, 0, 0, 0], &[]);
        check!(nl(ns, &fl).0 == 0, "netlink FLUSHSA");
        check!(
            drain(&other)
                .iter()
                .any(|m| m[1] == SADB_FLUSH && m[3] == SADB_SATYPE_ESP),
            "SADB_FLUSH for a netlink flush"
        );
        Ok(())
    })
}
kernel_test_in!("net/ipsec", smoke_pfkey_sa_round_trip);

/// A dump bigger than the receive buffer pauses and resumes as the
/// reader drains it.
fn smoke_pfkey_dump_flow_control() -> TestResult {
    in_ns(5, |ns| {
        let sk = PfkeySock::create(ns, 6000, BUF);
        for i in 0..8u32 {
            send(
                &sk,
                &esp_sa(SADB_ADD, 1, 0x500 + i, A, B, IPSEC_MODE_TRANSPORT),
            )
            .map_err(|_| "ADD")?;
            drain(&sk);
        }
        send(&sk, &pfmsg(SADB_DUMP, SADB_SATYPE_ESP, 1, &[])).map_err(|_| "DUMP")?;
        check!(sk.inq() != 0, "dump started");
        let queued = {
            let g = sk.inner.lock();
            g.queue.len()
        };
        check!(queued < 8, "dump paused at the receive buffer");
        // A second dump is -EBUSY while this one runs.
        send(&sk, &pfmsg(SADB_X_SPDDUMP, 0, 1, &[])).map_err(|_| "SPDDUMP")?;
        let mut seqs = Vec::new();
        let mut busy = false;
        let mut buf = alloc::vec![0u8; 4096];
        for _ in 0..64 {
            match sk.recv(&mut buf, MSG_DONTWAIT) {
                Ok((n, _)) => {
                    if buf[1] == SADB_DUMP {
                        seqs.push(rd_u32(&buf[..n], 8));
                    } else if buf[1] == SADB_X_SPDDUMP && buf[2] == EBUSY as u8 {
                        busy = true;
                    }
                }
                Err(_) => break,
            }
        }
        check!(seqs.len() == 8, "every SA dumped");
        check!(
            seqs[..7] == [1, 2, 3, 4, 5, 6, 7] && seqs[7] == 0,
            "numbered, last 0"
        );
        check!(busy, "second dump refused with -EBUSY");
        check!(!sk.dump_active(), "dump over");
        Ok(())
    })
}
kernel_test_in!("net/ipsec", smoke_pfkey_dump_flow_control);

// ── the key manager ────────────────────────────────────────────────────

/// ACQUIRE for a policy without an SA reaches registered sockets with a
/// proposal; a failed negotiation marks the larval state; lifetimes
/// produce SADB_EXPIRE; a NAT-T peer move SADB_X_NAT_T_NEW_MAPPING.
fn smoke_pfkey_acquire_expire_mapping() -> TestResult {
    in_ns(6, |ns| {
        let reg = sock(ns);
        let quiet = sock(ns);
        send(&reg, &pfmsg(SADB_REGISTER, SADB_SATYPE_ESP, 1, &[])).map_err(|_| "REGISTER")?;
        drain(&reg);
        // An outbound netlink policy with an ESP tunnel template, any
        // algorithm.
        let n = crate::xfrm::net(ns);
        let t = UserTmpl {
            id: XfrmId {
                daddr: xaddr(&O2),
                spi: 0,
                proto: IPPROTO_ESP,
            },
            family: AF_INET,
            saddr: xaddr(&O1),
            reqid: 9,
            mode: XFRM_MODE_TUNNEL,
            aalgos: !0,
            ealgos: !0,
            calgos: !0,
            ..Default::default()
        };
        let mut tb = alloc::vec![0u8; USER_TMPL_LEN];
        t.write(&mut tb);
        let p = UserpolicyInfo {
            sel: crate::xfrm::uapi::Selector {
                family: AF_INET,
                ..Default::default()
            },
            lft: crate::xfrm::uapi::LifetimeCfg::default(),
            priority: 5,
            dir: XFRM_POLICY_OUT,
            ..Default::default()
        };
        let mut pb = alloc::vec![0u8; USERPOLICY_INFO_LEN];
        p.write(&mut pb);
        check!(
            nl(
                ns,
                &nlmsg(XFRM_MSG_NEWPOLICY, NLM_F_ACK, &pb, &[(XFRMA_TMPL, &tb)])
            )
            .0 == 0,
            "netlink policy"
        );
        drain(&reg);
        drain(&quiet);
        let pkt = udp4(A, 1000, B, 2000);
        let fl = flow4(&pkt).ok_or("flow")?;
        let pol = n
            .policy_lookup(XFRM_POLICY_OUT, &fl, AF_INET, 0)
            .ok_or("policy lookup")?;
        let found = n.state_find(
            &xaddr(&O2),
            &xaddr(&O1),
            &fl,
            &pol.tmpls[0],
            &pol,
            AF_INET,
            0,
        );
        check!(
            matches!(found, Found::Pending),
            "registered PF_KEY socket takes the ACQUIRE"
        );
        let r = drain(&reg);
        check!(r.len() == 1 && r[0][1] == SADB_ACQUIRE, "SADB_ACQUIRE");
        check!(drain(&quiet).is_empty(), "only registered sockets");
        check!(
            captured(ns, XFRMNLGRP_ACQUIRE, XFRM_MSG_ACQUIRE),
            "netlink ACQUIRE too"
        );
        let m = &r[0];
        check!(
            m[3] == SADB_SATYPE_ESP && rd_u32(m, 12) == 0,
            "satype, pid 0"
        );
        let seq = rd_u32(m, 8);
        let larval = n
            .states()
            .into_iter()
            .find(|x| x.km_state() == KM_ACQ && x.reqid == 9)
            .ok_or("larval SA")?;
        check!(
            seq != 0 && larval.km_seq == seq,
            "sequence names the larval state"
        );
        let src = find_ext(m, SADB_EXT_ADDRESS_SRC).ok_or("SRC")?;
        let dst = find_ext(m, SADB_EXT_ADDRESS_DST).ok_or("DST")?;
        check!(src[12..16] == O1 && dst[12..16] == O2, "tunnel endpoints");
        let pe = find_ext(m, SADB_X_EXT_POLICY).ok_or("POLICY")?;
        check!(
            rd_u16(pe, 4) == IPSEC_POLICY_IPSEC
                && pe[6] == IPSEC_DIR_OUTBOUND
                && rd_u32(pe, 8) == pol.index()
                && rd_u32(pe, 12) == 5,
            "policy extension"
        );
        let prop = find_ext(m, SADB_EXT_PROPOSAL).ok_or("PROPOSAL")?;
        let usable = |r: &&algs::PfkeyAlg| r.supported && r.id < 32 && algs::available(r);
        let combs = EALGS.iter().filter(usable).count() * AALGS[1..].iter().filter(usable).count();
        check!(prop[4] == 32, "replay window 32");
        check!(
            (prop.len() - 8) / 72 == combs,
            "one comb per cipher x authenticator"
        );
        check!(
            prop[8..]
                .chunks_exact(72)
                .any(|c| c[0] == SADB_X_AALG_SHA2_256HMAC
                    && c[1] == SADB_X_EALG_AESCBC
                    && rd_u64(c, 48) == 86400
                    && rd_u64(c, 64) == 28800),
            "aes-cbc + hmac-sha256 with Linux's lifetimes"
        );
        // GETSPI with the ACQUIRE's sequence gives the larval state its SPI.
        let gs = pfmsg(
            SADB_GETSPI,
            SADB_SATYPE_ESP,
            seq,
            &[
                addr4(SADB_EXT_ADDRESS_SRC, O1, 0, 32, 0),
                addr4(SADB_EXT_ADDRESS_DST, O2, 0, 32, 0),
                sa2_ext(IPSEC_MODE_TUNNEL, 9),
                spirange_ext(0x7000, 0x7000),
            ],
        );
        send(&reg, &gs).map_err(|_| "GETSPI")?;
        let r = drain(&reg);
        check!(
            r.len() == 1 && r[0][1] == SADB_GETSPI && rd_u32(&r[0], 8) == seq,
            "GETSPI reply"
        );
        let sa = find_ext(&r[0], SADB_EXT_SA).ok_or("SA")?;
        check!(
            sa[4..8] == 0x7000u32.to_be_bytes() && sa[9] == SADB_SASTATE_LARVAL,
            "larval SA with the SPI"
        );
        check!(larval.spi() == 0x7000, "the ACQUIRE's state got it");
        // The key manager gives up on it.
        let mut fail = pfmsg(SADB_ACQUIRE, SADB_SATYPE_ESP, seq, &[]);
        fail[2] = 60; // ETIMEDOUT
        check!(errno_of(&reg, &fail)? == 0, "ACQUIRE with an errno");
        check!(
            larval.km_state() == KM_ERROR,
            "larval state is an error state"
        );
        // Lifetimes.
        let add = pfmsg(
            SADB_ADD,
            SADB_SATYPE_ESP,
            1,
            &[
                sa_ext(0x800, SADB_X_AALG_SHA2_256HMAC, SADB_X_EALG_AESCBC),
                addr4(SADB_EXT_ADDRESS_SRC, A, 0, 32, 0),
                addr4(SADB_EXT_ADDRESS_DST, B, 0, 32, 0),
                key_ext(SADB_EXT_KEY_AUTH, AKEY),
                key_ext(SADB_EXT_KEY_ENCRYPT, EKEY),
                lifetime_ext(SADB_EXT_LIFETIME_HARD, 20),
                lifetime_ext(SADB_EXT_LIFETIME_SOFT, 10),
            ],
        );
        send(&reg, &add).map_err(|_| "ADD")?;
        drain(&reg);
        drain(&quiet);
        let x = n
            .state_lookup(&xaddr(&B), 0x800, IPPROTO_ESP, AF_INET, 0)
            .ok_or("SA")?;
        check!(
            x.dynm.lock().lft.hard_add_expires_seconds == 20,
            "hard lifetime from SADB_EXT_LIFETIME_HARD"
        );
        let added = x.dynm.lock().curlft.add_time;
        crate::xfrm::state::tick_at(added + 11);
        let r = drain(&reg);
        let soft = r
            .iter()
            .find(|m| m[1] == SADB_EXPIRE)
            .ok_or("soft SADB_EXPIRE")?;
        check!(
            find_ext(soft, SADB_EXT_LIFETIME_SOFT).is_some()
                && find_ext(soft, SADB_EXT_LIFETIME_HARD).is_none(),
            "soft expire carries the soft lifetime"
        );
        check!(
            find_ext(soft, SADB_EXT_KEY_AUTH).is_none(),
            "no keys in an expire"
        );
        check!(
            drain(&quiet).is_empty(),
            "expire goes to registered sockets"
        );
        crate::xfrm::state::tick_at(added + 21);
        let r = drain(&reg);
        check!(
            r.iter().any(|m| m[1] == SADB_EXPIRE
                && find_ext(m, SADB_EXT_LIFETIME_HARD).is_some()
                && rd_u32(&m[..], 8) == 0),
            "hard SADB_EXPIRE"
        );
        // NAT-T: a peer that moved.
        let natt = pfmsg(
            SADB_ADD,
            SADB_SATYPE_ESP,
            1,
            &[
                sa_ext(0x900, SADB_X_AALG_SHA2_256HMAC, SADB_X_EALG_AESCBC),
                addr4(SADB_EXT_ADDRESS_SRC, A, 0, 32, 0),
                addr4(SADB_EXT_ADDRESS_DST, B, 0, 32, 0),
                key_ext(SADB_EXT_KEY_AUTH, AKEY),
                key_ext(SADB_EXT_KEY_ENCRYPT, EKEY),
                ext(SADB_X_EXT_NAT_T_TYPE, &[2, 0, 0, 0]),
                ext(SADB_X_EXT_NAT_T_SPORT, &[0x11, 0x94, 0, 0]),
                ext(SADB_X_EXT_NAT_T_DPORT, &[0x11, 0x94, 0, 0]),
            ],
        );
        send(&reg, &natt).map_err(|_| "NAT-T ADD")?;
        let r = drain(&reg);
        check!(
            r.len() == 1 && find_ext(&r[0], SADB_X_EXT_NAT_T_TYPE).is_some_and(|t| t[4] == 2),
            "NAT-T SA reported with its encapsulation"
        );
        let x = n
            .state_lookup(&xaddr(&B), 0x900, IPPROTO_ESP, AF_INET, 0)
            .ok_or("NAT-T SA")?;
        km_new_mapping(ns, &x, &xaddr(&O2), 4501);
        let r = drain(&reg);
        check!(
            r.len() == 1 && r[0][1] == SADB_X_NAT_T_NEW_MAPPING,
            "NEW_MAPPING"
        );
        let m = &r[0];
        let sp = find_ext(m, SADB_X_EXT_NAT_T_SPORT).ok_or("SPORT")?;
        let dp = find_ext(m, SADB_X_EXT_NAT_T_DPORT).ok_or("DPORT")?;
        let nd = find_ext(m, SADB_EXT_ADDRESS_DST).ok_or("new address")?;
        check!(
            sp[4..6] == 4500u16.to_be_bytes()
                && dp[4..6] == 4501u16.to_be_bytes()
                && nd[12..16] == O2,
            "old port, new address and port"
        );
        Ok(())
    })
}
kernel_test_in!("net/ipsec", smoke_pfkey_acquire_expire_mapping);

// ── policies ───────────────────────────────────────────────────────────

/// SPDADD / SPDUPDATE / SPDGET / SPDDUMP / SPDDELETE / SPDDELETE2 /
/// SPDFLUSH, and netlink's policies on PF_KEY sockets.
fn smoke_pfkey_spd_round_trip() -> TestResult {
    in_ns(7, |ns| {
        let sk = sock(ns);
        let other = sock(ns);
        let n = crate::xfrm::net(ns);
        let tunnel = ipsecreq(
            IPPROTO_ESP,
            IPSEC_MODE_TUNNEL,
            IPSEC_LEVEL_UNIQUE,
            0,
            Some((O1, O2)),
        );
        let add = |ty: u8, prio: u32, reqs: &[Vec<u8>]| {
            let mut p = policy_ext(IPSEC_POLICY_IPSEC, IPSEC_DIR_OUTBOUND, 0, reqs);
            p[12..16].copy_from_slice(&prio.to_ne_bytes());
            pfmsg(
                ty,
                0,
                21,
                &[
                    addr4(SADB_EXT_ADDRESS_SRC, [10, 1, 0, 0], 0, 16, 255),
                    addr4(SADB_EXT_ADDRESS_DST, [10, 2, 0, 0], 443, 16, 6),
                    p,
                ],
            )
        };
        send(&sk, &add(SADB_X_SPDADD, 7, core::slice::from_ref(&tunnel))).map_err(|_| "SPDADD")?;
        let r = drain(&sk);
        check!(
            r.len() == 1 && r[0][1] == SADB_X_SPDADD && rd_u32(&r[0], 8) == 21,
            "SPDADD notification"
        );
        check!(drain(&other).len() == 1, "to every socket");
        check!(
            captured(ns, XFRMNLGRP_POLICY, XFRM_MSG_NEWPOLICY),
            "NEWPOLICY multicast"
        );
        let pols = n.policies();
        check!(
            pols.len() == 1 && pols[0].0 == XFRM_POLICY_OUT,
            "one outbound policy"
        );
        let pol = &pols[0].1;
        check!(
            pol.sel.prefixlen_s == 16 && pol.sel.prefixlen_d == 16 && pol.sel.proto == 6,
            "selector prefixes and protocol"
        );
        check!(
            pol.sel.dport == 443 && pol.sel.dport_mask == 0xffff && pol.sel.sport_mask == 0,
            "selector ports"
        );
        check!(
            pol.priority == 7 && pol.family == AF_INET,
            "priority, family"
        );
        let t = pol.tmpls.first().ok_or("template")?;
        check!(
            t.mode == XFRM_MODE_TUNNEL
                && t.id.proto == IPPROTO_ESP
                && t.saddr[..4] == O1
                && t.id.daddr[..4] == O2
                && t.encap_family == AF_INET,
            "tunnel template"
        );
        check!(
            t.reqid > IPSEC_MANUAL_REQID_MAX,
            "UNIQUE level got a generated reqid"
        );
        check!(
            t.allalgs && t.ealgos == 0,
            "KAME templates take any algorithm"
        );
        let index = pol.index();
        // The notification describes the policy.
        let m = &r[0];
        let pe = find_ext(m, SADB_X_EXT_POLICY).ok_or("POLICY")?;
        check!(
            rd_u16(pe, 4) == IPSEC_POLICY_IPSEC
                && pe[6] == IPSEC_DIR_OUTBOUND
                && rd_u32(pe, 8) == index,
            "policy extension"
        );
        let rq = &pe[16..];
        check!(
            usize::from(rd_u16(rq, 0)) == 48
                && rd_u16(rq, 2) == u16::from(IPPROTO_ESP)
                && rq[4] == IPSEC_MODE_TUNNEL
                && rq[5] == IPSEC_LEVEL_UNIQUE
                && rd_u32(rq, 8) == t.reqid
                && rq[20..24] == O1
                && rq[36..40] == O2,
            "ipsecrequest"
        );
        let dst = find_ext(m, SADB_EXT_ADDRESS_DST).ok_or("DST")?;
        check!(
            dst[4] == 6 && dst[5] == 16 && dst[10..12] == 443u16.to_be_bytes(),
            "DST"
        );
        check!(
            errno_of(&sk, &add(SADB_X_SPDADD, 7, core::slice::from_ref(&tunnel)))? == EEXIST as u8,
            "SPDADD of the same selector"
        );
        drain(&other);
        send(&sk, &add(SADB_X_SPDUPDATE, 9, &[tunnel])).map_err(|_| "SPDUPDATE")?;
        check!(
            drain(&sk).iter().any(|m| m[1] == SADB_X_SPDUPDATE),
            "SPDUPDATE notification"
        );
        drain(&other);
        let pols = n.policies();
        check!(
            pols.len() == 1 && pols[0].1.priority == 9,
            "replaced in place"
        );
        check!(pols[0].1.index() == index, "keeping its index");
        // SPDGET by index.
        let get = pfmsg(SADB_X_SPDGET, 0, 31, &[policy_ext(0, 0, index, &[])]);
        send(&sk, &get).map_err(|_| "SPDGET")?;
        let r = drain(&sk);
        check!(
            r.len() == 1 && r[0][1] == SADB_X_SPDGET && rd_u32(&r[0], 8) == 31 && r[0][3] == 0,
            "SPDGET reply"
        );
        check!(drain(&other).is_empty(), "SPDGET answers the sender only");
        // A netlink policy reaches PF_KEY.
        let p = UserpolicyInfo {
            sel: crate::xfrm::uapi::Selector {
                family: AF_INET,
                daddr: xaddr(&[10, 9, 0, 0]),
                prefixlen_d: 16,
                ..Default::default()
            },
            lft: crate::xfrm::uapi::LifetimeCfg::default(),
            dir: XFRM_POLICY_IN,
            ..Default::default()
        };
        let mut pb = alloc::vec![0u8; USERPOLICY_INFO_LEN];
        p.write(&mut pb);
        check!(
            nl(ns, &nlmsg(XFRM_MSG_NEWPOLICY, NLM_F_ACK, &pb, &[])).0 == 0,
            "netlink policy"
        );
        let r = drain(&other);
        check!(
            r.len() == 1
                && r[0][1] == SADB_X_SPDADD
                && find_ext(&r[0], SADB_X_EXT_POLICY)
                    .is_some_and(|p| p[6] == IPSEC_DIR_INBOUND && rd_u16(p, 4) == IPSEC_POLICY_NONE),
            "SADB_X_SPDADD for a netlink policy"
        );
        drain(&sk);
        // SPDDUMP.
        send(&sk, &pfmsg(SADB_X_SPDDUMP, 0, 1, &[])).map_err(|_| "SPDDUMP")?;
        let d = drain(&sk);
        check!(
            d.len() == 2 && d.iter().all(|m| m[1] == SADB_X_SPDDUMP) && rd_u32(&d[1], 8) == 0,
            "two policies dumped, last with sequence 0"
        );
        check!(
            find_ext(&d[0], SADB_X_EXT_POLICY).is_some_and(|p| p[6] == IPSEC_DIR_INBOUND),
            "newest first"
        );
        // SPDDELETE by selector.
        let del = pfmsg(
            SADB_X_SPDDELETE,
            0,
            41,
            &[
                addr4(SADB_EXT_ADDRESS_SRC, [0, 0, 0, 0], 0, 0, 255),
                addr4(SADB_EXT_ADDRESS_DST, [10, 9, 0, 0], 0, 16, 255),
                policy_ext(IPSEC_POLICY_NONE, IPSEC_DIR_INBOUND, 0, &[]),
            ],
        );
        send(&sk, &del).map_err(|_| "SPDDELETE")?;
        check!(
            drain(&sk)
                .iter()
                .any(|m| m[1] == SADB_X_SPDDELETE && m[2] == 0),
            "SPDDELETE notification"
        );
        check!(
            captured(ns, XFRMNLGRP_POLICY, XFRM_MSG_DELPOLICY),
            "DELPOLICY multicast"
        );
        // SPDDELETE2 by index.
        let del2 = pfmsg(SADB_X_SPDDELETE2, 0, 42, &[policy_ext(0, 0, index, &[])]);
        send(&sk, &del2).map_err(|_| "SPDDELETE2")?;
        check!(
            drain(&sk)
                .iter()
                .any(|m| m[1] == SADB_X_SPDDELETE2 && m[2] == 0),
            "SPDDELETE2 notification"
        );
        check!(n.policies().is_empty(), "SPD empty");
        // SPDFLUSH.
        send(&sk, &add(SADB_X_SPDADD, 1, &[])).map_err(|_| "SPDADD 2")?;
        drain(&sk);
        drain(&other);
        send(&sk, &pfmsg(SADB_X_SPDFLUSH, 0, 51, &[])).map_err(|_| "SPDFLUSH")?;
        let r = drain(&sk);
        check!(
            r.len() == 2 && r.iter().all(|m| m[1] == SADB_X_SPDFLUSH),
            "flush answer and notification"
        );
        check!(drain(&other).len() == 1, "notification to the other socket");
        check!(
            captured(ns, XFRMNLGRP_POLICY, XFRM_MSG_FLUSHPOLICY),
            "FLUSHPOLICY multicast"
        );
        check!(n.policies().is_empty(), "flushed");
        Ok(())
    })
}
kernel_test_in!("net/ipsec", smoke_pfkey_spd_round_trip);

// ── MIGRATE and sub policies ───────────────────────────────────────────

/// A `sockaddr_in` without a port.
fn sin(a: [u8; 4]) -> [u8; 16] {
    let mut b = [0u8; 16];
    b[0..2].copy_from_slice(&AF_INET.to_ne_bytes());
    b[4..8].copy_from_slice(&a);
    b
}

/// SADB_X_MIGRATE moves an SA and the outbound policy's tunnel template
/// to new endpoints; the move is announced to every PF_KEY socket and to
/// netlink. Malformed requests fail with Linux's errnos first.
fn smoke_pfkey_migrate() -> TestResult {
    in_ns(9, |ns| {
        let sk = sock(ns);
        let other = sock(ns);
        let n = crate::xfrm::net(ns);
        send(&sk, &esp_sa(SADB_ADD, 1, 0x7100, O1, O2, IPSEC_MODE_TUNNEL)).map_err(|_| "ADD")?;
        let tunnel = |s: [u8; 4], d: [u8; 4]| {
            ipsecreq(
                IPPROTO_ESP,
                IPSEC_MODE_TUNNEL,
                IPSEC_LEVEL_REQUIRE,
                0,
                Some((s, d)),
            )
        };
        let spd = pfmsg(
            SADB_X_SPDADD,
            0,
            1,
            &[
                addr4(SADB_EXT_ADDRESS_SRC, [10, 1, 0, 0], 0, 16, 255),
                addr4(SADB_EXT_ADDRESS_DST, [10, 2, 0, 0], 0, 16, 255),
                policy_ext(IPSEC_POLICY_IPSEC, IPSEC_DIR_OUTBOUND, 0, &[tunnel(O1, O2)]),
            ],
        );
        send(&sk, &spd).map_err(|_| "SPDADD")?;
        drain(&sk);
        drain(&other);
        let mut kma = alloc::vec![0u8; 4];
        kma.extend_from_slice(&sin(A));
        kma.extend_from_slice(&sin(B));
        let mig = |dir: u8, dst: [u8; 4], reqs: &[Vec<u8>]| {
            pfmsg(
                SADB_X_MIGRATE,
                SADB_SATYPE_ESP,
                61,
                &[
                    ext(SADB_X_EXT_KMADDRESS, &kma),
                    addr4(SADB_EXT_ADDRESS_SRC, [10, 1, 0, 0], 0, 16, 255),
                    addr4(SADB_EXT_ADDRESS_DST, dst, 0, 16, 255),
                    policy_ext(IPSEC_POLICY_IPSEC, dir, 0, reqs),
                ],
            )
        };
        let pair = [tunnel(O1, O2), tunnel(A, B)];
        let net2 = [10, 2, 0, 0];
        check!(
            errno_of(&sk, &mig(4, net2, &pair))? == EINVAL as u8,
            "direction 4"
        );
        check!(
            errno_of(&sk, &mig(0, net2, &pair))? == EINVAL as u8,
            "direction 0"
        );
        check!(
            errno_of(&sk, &mig(IPSEC_DIR_OUTBOUND, net2, &pair[..1]))? == EINVAL as u8,
            "a request without its new half"
        );
        let ah = ipsecreq(
            IPPROTO_AH,
            IPSEC_MODE_TUNNEL,
            IPSEC_LEVEL_REQUIRE,
            0,
            Some((A, B)),
        );
        check!(
            errno_of(&sk, &mig(IPSEC_DIR_OUTBOUND, net2, &[tunnel(O1, O2), ah]))? == EINVAL as u8,
            "halves with different protocols"
        );
        check!(
            errno_of(&sk, &mig(IPSEC_DIR_OUTBOUND, [10, 3, 0, 0], &pair))? == ENOENT as u8,
            "no policy for the selector"
        );
        drain(&other);
        // The move.
        send(&sk, &mig(IPSEC_DIR_OUTBOUND, net2, &pair)).map_err(|_| "MIGRATE")?;
        let r = drain(&sk);
        check!(
            r.len() == 1 && drain(&other).len() == 1,
            "SADB_X_MIGRATE to every socket, no other reply"
        );
        let m = &r[0];
        check!(
            m[1] == SADB_X_MIGRATE
                && m[2] == 0
                && m[3] == SADB_SATYPE_ESP
                && rd_u32(m, 8) == 0
                && rd_u32(m, 12) == 0,
            "SADB_X_MIGRATE header"
        );
        let k = find_ext(m, SADB_X_EXT_KMADDRESS).ok_or("KMADDRESS")?;
        check!(
            k.len() == 40 && k[12..16] == A && k[28..32] == B,
            "key manager addresses"
        );
        let src = find_ext(m, SADB_EXT_ADDRESS_SRC).ok_or("SRC")?;
        check!(
            src[5] == 16 && src[12..16] == [10, 1, 0, 0],
            "selector source"
        );
        let pe = find_ext(m, SADB_X_EXT_POLICY).ok_or("POLICY")?;
        check!(
            pe.len() == 16 + 2 * 48
                && rd_u16(pe, 4) == IPSEC_POLICY_IPSEC
                && pe[6] == IPSEC_DIR_OUTBOUND,
            "policy extension with one request pair"
        );
        let (old, new) = (&pe[16..64], &pe[64..112]);
        check!(
            old[4] == IPSEC_MODE_TUNNEL
                && old[5] == IPSEC_LEVEL_REQUIRE
                && old[20..24] == O1
                && old[36..40] == O2
                && new[20..24] == A
                && new[36..40] == B,
            "old and new endpoints"
        );
        check!(
            captured(ns, XFRMNLGRP_MIGRATE, XFRM_MSG_MIGRATE),
            "XFRM_MSG_MIGRATE multicast"
        );
        let x = n
            .state_lookup(&xaddr(&B), 0x7100, IPPROTO_ESP, AF_INET, 0)
            .ok_or("moved SA")?;
        check!(x.saddr[..4] == A, "SA from the new source");
        check!(
            n.state_lookup(&xaddr(&O2), 0x7100, IPPROTO_ESP, AF_INET, 0)
                .is_none(),
            "old SA gone"
        );
        let pols = n.policies();
        check!(
            pols.iter().any(|(d, p)| *d == XFRM_POLICY_OUT
                && p.tmpls
                    .first()
                    .is_some_and(|t| t.saddr[..4] == A && t.id.daddr[..4] == B)),
            "template moved"
        );
        Ok(())
    })
}
kernel_test_in!("net/ipsec", smoke_pfkey_migrate);

/// PF_KEY sees main-type policies only, as on Linux: sub policies are
/// neither reported, dumped, found by index nor flushed through it.
fn smoke_pfkey_sub_policies_hidden() -> TestResult {
    in_ns(10, |ns| {
        let sk = sock(ns);
        let n = crate::xfrm::net(ns);
        let p = UserpolicyInfo {
            sel: crate::xfrm::uapi::Selector {
                family: AF_INET,
                daddr: xaddr(&[10, 9, 0, 0]),
                prefixlen_d: 16,
                ..Default::default()
            },
            lft: crate::xfrm::uapi::LifetimeCfg::default(),
            dir: XFRM_POLICY_OUT,
            ..Default::default()
        };
        let mut pb = alloc::vec![0u8; USERPOLICY_INFO_LEN];
        p.write(&mut pb);
        let sub = [XFRM_POLICY_TYPE_SUB, 0, 0, 0, 0, 0];
        check!(
            nl(
                ns,
                &nlmsg(
                    XFRM_MSG_NEWPOLICY,
                    NLM_F_ACK,
                    &pb,
                    &[(XFRMA_POLICY_TYPE, &sub)]
                )
            )
            .0 == 0,
            "netlink sub policy"
        );
        check!(drain(&sk).is_empty(), "a sub policy is not reported");
        let index = n
            .policies()
            .iter()
            .find(|(_, p)| p.ptype == XFRM_POLICY_TYPE_SUB)
            .map(|(_, p)| p.index())
            .ok_or("sub policy in the SPD")?;
        check!(
            errno_of(
                &sk,
                &pfmsg(SADB_X_SPDGET, 0, 1, &[policy_ext(0, 0, index, &[])])
            )? == ENOENT as u8,
            "SPDGET does not find a sub policy"
        );
        check!(
            errno_of(&sk, &pfmsg(SADB_X_SPDDUMP, 0, 1, &[]))? == ENOENT as u8,
            "SPDDUMP lists no sub policy"
        );
        // The same selector as a main policy is a different policy.
        check!(
            nl(ns, &nlmsg(XFRM_MSG_NEWPOLICY, NLM_F_ACK, &pb, &[])).0 == 0,
            "netlink main policy"
        );
        check!(drain(&sk).len() == 1, "a main policy is reported");
        send(&sk, &pfmsg(SADB_X_SPDFLUSH, 0, 2, &[])).map_err(|_| "SPDFLUSH")?;
        drain(&sk);
        let left = n.policies();
        check!(
            left.len() == 1 && left[0].1.ptype == XFRM_POLICY_TYPE_SUB,
            "SPDFLUSH leaves the sub policy"
        );
        check!(
            nl(
                ns,
                &nlmsg(
                    XFRM_MSG_FLUSHPOLICY,
                    NLM_F_ACK,
                    &[],
                    &[(XFRMA_POLICY_TYPE, &sub)]
                )
            )
            .0 == 0,
            "netlink sub-policy flush"
        );
        check!(n.policies().is_empty(), "sub policies flushed");
        check!(drain(&sk).is_empty(), "a sub-policy flush is not reported");
        Ok(())
    })
}
kernel_test_in!("net/ipsec", smoke_pfkey_sub_policies_hidden);

// ── IP_IPSEC_POLICY ────────────────────────────────────────────────────

struct TestSock(SockBinding);

impl XfrmSock for TestSock {
    fn xfrm_proto(&self) -> Option<u8> {
        Some(self.0.proto)
    }

    fn xfrm_binding(&self) -> Option<SockBinding> {
        Some(self.0)
    }
}

/// An IPv4 UDP datagram `src:sport` → `dst:dport`.
fn udp4(src: [u8; 4], sport: u16, dst: [u8; 4], dport: u16) -> Vec<u8> {
    let mut p = alloc::vec![0u8; 28];
    p[0] = 0x45;
    p[6] = 0x40;
    p[8] = 64;
    p[12..16].copy_from_slice(&src);
    p[16..20].copy_from_slice(&dst);
    p[20..22].copy_from_slice(&sport.to_be_bytes());
    p[22..24].copy_from_slice(&dport.to_be_bytes());
    p[24..26].copy_from_slice(&9u16.to_be_bytes());
    p.push(b'k');
    let total = p.len();
    crate::xfrm::input::fix_v4(&mut p[..20], total, IPPROTO_UDP);
    p
}

/// `setsockopt(IP_IPSEC_POLICY)` compiles a KAME policy into a socket
/// policy: outbound traffic of the socket asks the registered key manager
/// for an SA (and gets one through GETSPI + UPDATE), inbound plaintext is
/// refused until it arrives through an SA. Malformed values fail as on
/// Linux with both key managers.
fn smoke_pfkey_ip_ipsec_policy() -> TestResult {
    in_ns(8, |ns| {
        let n = crate::xfrm::net(ns);
        let km = sock(ns);
        send(&km, &pfmsg(SADB_REGISTER, SADB_SATYPE_ESP, 1, &[])).map_err(|_| "REGISTER")?;
        drain(&km);
        let s: TcbArc<dyn XfrmSock> = TcbArc::new(TestSock(SockBinding {
            net_ns_id: ns,
            family: AF_INET,
            proto: IPPROTO_UDP,
            addr: xaddr(&A),
            port: 1000,
        }));
        let w: TcbWeak<dyn XfrmSock> = TcbArc::downgrade(&s);
        let set =
            |name: i32, v: &[u8]| crate::xfrm::sock::user_policy(&w, ns, AF_INET, name, Some(v));
        let esp = ipsecreq(
            IPPROTO_ESP,
            IPSEC_MODE_TRANSPORT,
            IPSEC_LEVEL_REQUIRE,
            0,
            None,
        );
        let out = policy_ext(
            IPSEC_POLICY_IPSEC,
            IPSEC_DIR_OUTBOUND,
            0,
            core::slice::from_ref(&esp),
        );
        // Errors.
        check!(
            set(IP_XFRM_POLICY, &out) == Err(EOPNOTSUPP),
            "KAME value under IP_XFRM_POLICY"
        );
        check!(
            set(IPV6_IPSEC_POLICY, &out) == Err(EOPNOTSUPP),
            "IPV6 option on an IPv4 socket"
        );
        check!(
            crate::xfrm::sock::user_policy(&w, ns, 1, IP_IPSEC_POLICY, Some(&out)) == Err(EINVAL),
            "AF_UNIX socket"
        );
        check!(
            set(IP_IPSEC_POLICY, &out[..8]) == Err(EINVAL),
            "shorter than sadb_x_policy"
        );
        let fwd = policy_ext(
            IPSEC_POLICY_IPSEC,
            IPSEC_DIR_FWD,
            0,
            core::slice::from_ref(&esp),
        );
        check!(
            set(IP_IPSEC_POLICY, &fwd) == Err(EINVAL),
            "forward direction"
        );
        let mut bad = out.clone();
        bad[4..6].copy_from_slice(&5u16.to_ne_bytes());
        check!(
            set(IP_IPSEC_POLICY, &bad) == Err(EINVAL),
            "policy type past BYPASS"
        );
        let mut long = out.clone();
        long[0..2].copy_from_slice(&9u16.to_ne_bytes());
        check!(
            set(IP_IPSEC_POLICY, &long) == Err(EINVAL),
            "length past the value"
        );
        let seven: Vec<Vec<u8>> = (0..7).map(|_| esp.clone()).collect();
        let deep = policy_ext(IPSEC_POLICY_IPSEC, IPSEC_DIR_OUTBOUND, 0, &seven);
        check!(set(IP_IPSEC_POLICY, &deep) == Err(ELOOP), "seven templates");
        let mut ctx = out.clone();
        ctx.extend_from_slice(&ext(SADB_X_EXT_SEC_CTX, &[1, 1, 200, 0]));
        check!(
            set(IP_IPSEC_POLICY, &ctx) == Err(EINVAL),
            "malformed security context"
        );
        check!(
            crate::xfrm::sock::socket_policies(ns).is_empty(),
            "nothing installed"
        );
        // Outbound.
        check!(set(IP_IPSEC_POLICY, &out) == Ok(()), "IP_IPSEC_POLICY out");
        let sp = crate::xfrm::sock::socket_policies(ns);
        check!(
            sp.len() == 1 && sp[0].0 == XFRM_POLICY_OUT,
            "socket policy out"
        );
        let pol = sp[0].1.clone();
        check!(
            pol.family == AF_INET && pol.tmpls.len() == 1 && pol.tmpls[0].id.proto == IPPROTO_ESP,
            "compiled template"
        );
        check!(
            (pol.index() & 7) as u8 == 3 + XFRM_POLICY_OUT,
            "socket policy index"
        );
        let pkt = udp4(A, 1000, B, 2000);
        check!(
            matches!(
                crate::xfrm::output::local_out(ns, &pkt, 1500),
                crate::xfrm::output::Out::Consumed
            ),
            "plaintext held back"
        );
        let r = drain(&km);
        let acq = r
            .iter()
            .find(|m| m[1] == SADB_ACQUIRE)
            .ok_or("SADB_ACQUIRE")?;
        let pe = find_ext(acq, SADB_X_EXT_POLICY).ok_or("POLICY")?;
        check!(
            rd_u32(pe, 8) == pol.index(),
            "ACQUIRE names the socket policy"
        );
        check!(
            find_ext(acq, SADB_EXT_PROPOSAL).is_some_and(|p| p.len() == 8),
            "KAME template: empty proposal, as on Linux"
        );
        let seq = rd_u32(acq, 8);
        let gs = pfmsg(
            SADB_GETSPI,
            SADB_SATYPE_ESP,
            seq,
            &[
                addr4(SADB_EXT_ADDRESS_SRC, A, 0, 32, 0),
                addr4(SADB_EXT_ADDRESS_DST, B, 0, 32, 0),
                spirange_ext(0x6000, 0x6fff),
            ],
        );
        send(&km, &gs).map_err(|_| "GETSPI")?;
        let r = drain(&km);
        let sa = find_ext(&r[0], SADB_EXT_SA).ok_or("GETSPI SA")?;
        let spi = u32::from_be_bytes([sa[4], sa[5], sa[6], sa[7]]);
        check!((0x6000..=0x6fff).contains(&spi), "SPI from the range");
        send(
            &km,
            &esp_sa(SADB_UPDATE, seq, spi, A, B, IPSEC_MODE_TRANSPORT),
        )
        .map_err(|_| "UPDATE")?;
        let r = drain(&km);
        check!(
            r.len() == 1 && r[0][1] == SADB_UPDATE && r[0][2] == 0,
            "UPDATE completes the larval SA"
        );
        let fl = flow4(&pkt).ok_or("flow")?;
        let found = n.state_find(&fl.daddr, &fl.saddr, &fl, &pol.tmpls[0], &pol, AF_INET, 0);
        check!(
            matches!(found, Found::Valid(ref x) if x.spi() == spi),
            "the socket's traffic now has its SA"
        );
        // Inbound.
        let inb = policy_ext(IPSEC_POLICY_IPSEC, IPSEC_DIR_INBOUND, 0, &[esp]);
        check!(set(IP_IPSEC_POLICY, &inb) == Ok(()), "IP_IPSEC_POLICY in");
        let back = flow4(&udp4(B, 2000, A, 1000)).ok_or("inbound flow")?;
        let sock_pol = crate::xfrm::sock::sock_policy(ns, XFRM_POLICY_IN, &back, 0);
        check!(sock_pol.is_some(), "inbound socket policy applies");
        check!(
            policy_check(&n, XFRM_POLICY_IN, &back, &[], 0, sock_pol.clone(), 0).is_none(),
            "plaintext refused"
        );
        send(
            &km,
            &esp_sa(SADB_ADD, 1, 0x6100, B, A, IPSEC_MODE_TRANSPORT),
        )
        .map_err(|_| "ADD in")?;
        let x = n
            .state_lookup(&xaddr(&A), 0x6100, IPPROTO_ESP, AF_INET, 0)
            .ok_or("inbound SA")?;
        check!(
            policy_check(
                &n,
                XFRM_POLICY_IN,
                &back,
                &[SpEntry::of(&x)],
                0,
                sock_pol,
                0
            )
            .is_some(),
            "ESP-protected traffic accepted"
        );
        // DISCARD drops; a null value clears both directions.
        let discard = policy_ext(IPSEC_POLICY_DISCARD, IPSEC_DIR_OUTBOUND, 0, &[]);
        check!(set(IP_IPSEC_POLICY, &discard) == Ok(()), "discard policy");
        let blocked = n.stat(crate::xfrm::Mib::OutPolBlock);
        check!(
            matches!(
                crate::xfrm::output::local_out(ns, &pkt, 1500),
                crate::xfrm::output::Out::Consumed
            ) && n.stat(crate::xfrm::Mib::OutPolBlock) == blocked + 1,
            "discard drops"
        );
        let unique = ipsecreq(
            IPPROTO_ESP,
            IPSEC_MODE_TRANSPORT,
            IPSEC_LEVEL_UNIQUE,
            0,
            None,
        );
        let uq = policy_ext(IPSEC_POLICY_IPSEC, IPSEC_DIR_OUTBOUND, 0, &[unique]);
        check!(set(IP_IPSEC_POLICY, &uq) == Ok(()), "unique policy");
        let sp = crate::xfrm::sock::socket_policies(ns);
        check!(
            sp.iter()
                .any(|(d, p)| *d == XFRM_POLICY_OUT && p.tmpls[0].reqid > IPSEC_MANUAL_REQID_MAX),
            "generated reqid"
        );
        // SPDDUMP lists socket policies with directions 4 and 5.
        drain(&km);
        send(&km, &pfmsg(SADB_X_SPDDUMP, 0, 1, &[])).map_err(|_| "SPDDUMP")?;
        let d = drain(&km);
        let dirs: Vec<u8> = d
            .iter()
            .filter_map(|m| find_ext(m, SADB_X_EXT_POLICY).map(|p| p[6]))
            .collect();
        check!(
            dirs.contains(&(XFRM_POLICY_MAX + XFRM_POLICY_IN + 1))
                && dirs.contains(&(XFRM_POLICY_MAX + XFRM_POLICY_OUT + 1)),
            "socket policies dumped"
        );
        check!(
            crate::xfrm::sock::user_policy(&w, ns, AF_INET, IP_IPSEC_POLICY, None) == Ok(()),
            "clear"
        );
        check!(crate::xfrm::sock::socket_policies(ns).is_empty(), "cleared");
        // IPv6 sockets take IPV6_IPSEC_POLICY.
        let s6: TcbArc<dyn XfrmSock> = TcbArc::new(TestSock(SockBinding {
            net_ns_id: ns,
            family: AF_INET6,
            proto: IPPROTO_UDP,
            addr: A6,
            port: 1000,
        }));
        let w6: TcbWeak<dyn XfrmSock> = TcbArc::downgrade(&s6);
        let out6 = policy_ext(
            IPSEC_POLICY_IPSEC,
            IPSEC_DIR_OUTBOUND,
            0,
            &[ipsecreq(
                IPPROTO_ESP,
                IPSEC_MODE_TRANSPORT,
                IPSEC_LEVEL_REQUIRE,
                0,
                None,
            )],
        );
        check!(
            crate::xfrm::sock::user_policy(&w6, ns, AF_INET6, IP_IPSEC_POLICY, Some(&out6))
                == Err(EOPNOTSUPP),
            "IPv4 option on an IPv6 socket"
        );
        check!(
            crate::xfrm::sock::user_policy(&w6, ns, AF_INET6, IPV6_IPSEC_POLICY, Some(&out6))
                == Ok(()),
            "IPV6_IPSEC_POLICY"
        );
        check!(
            crate::xfrm::sock::socket_policies(ns)
                .iter()
                .any(|(_, p)| p.family == AF_INET6),
            "IPv6 socket policy"
        );
        crate::xfrm::sock::user_policy(&w6, ns, AF_INET6, IPV6_IPSEC_POLICY, None)
            .map_err(|_| "clear v6")?;
        Ok(())
    })
}
kernel_test_in!("net/ipsec", smoke_pfkey_ip_ipsec_policy);
