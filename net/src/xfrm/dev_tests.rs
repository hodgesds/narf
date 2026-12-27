// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Related Linux source (v7.3-rc4): net/xfrm/xfrm_interface_core.c, include/uapi/linux/if_link.h
// Linux kernel credits: see LICENSES.md.

//! Kernel tests (`net/ipsec`) for xfrm interfaces: `ip link` create,
//! change and delete over rtnetlink with Linux's errnos, what a link dump
//! reports, namespace teardown; and traffic through a pair of interfaces
//! in two namespaces joined by a captured Ethernet "wire" — both ways,
//! the per-interface counters, the transmit errors (no policy, routing
//! loop, too big), receive errors, an interface that is down, and an
//! interface moved to a third namespace.

use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use narf_kernel_test::{kernel_test_in, TestResult};
use narf_lib::sync::SharedRegistryLock;

use super::dev::{self, XfrmIfParms, IFLA_XFRM_COLLECT_METADATA, IFLA_XFRM_IF_ID, IFLA_XFRM_LINK};
use super::subpolicy_tests::{tmpl, tmpls};
use super::tests::{add_sa, alg, errno, msg, req, sa, udp4, udp6, A6, B6, NLM_F_ACK};
use super::uapi::*;

type R = Result<(), &'static str>;

macro_rules! check {
    ($c:expr, $m:literal) => {
        if !$c {
            return Err($m);
        }
    };
}

const EINVAL: i32 = 22;
const EEXIST: i32 = 17;
const ERANGE: i32 = 34;

const NS_RTNL: u64 = 0x7846_6901;
const NS_RTNL2: u64 = 0x7846_6902;
const NS_A: u64 = 0x7846_6911;
const NS_B: u64 = 0x7846_6912;
const NS_C: u64 = 0x7846_6913;

const IF_ID: u32 = 42;
const KEY: [u8; 20] = [
    0x4c, 0x80, 0xcd, 0xef, 0xbb, 0x5d, 0x10, 0xda, 0x90, 0x6a, 0xc7, 0x3c, 0x36, 0x13, 0xa6, 0x34,
    0x2e, 0x43, 0x3c, 0x01,
];

// ── rtnetlink ───────────────────────────────────────────────────────────

fn nl_msg(ty: u16, flags: u16, payload: &[u8]) -> Vec<u8> {
    let mut m = Vec::new();
    m.extend_from_slice(&((16 + payload.len()) as u32).to_ne_bytes());
    m.extend_from_slice(&ty.to_ne_bytes());
    m.extend_from_slice(&flags.to_ne_bytes());
    m.extend_from_slice(&9u32.to_ne_bytes());
    m.extend_from_slice(&0u32.to_ne_bytes());
    m.extend_from_slice(payload);
    m
}

fn rtnl_in(ns: u64, m: &[u8]) -> Vec<Vec<u8>> {
    crate::netlink_route::build_replies_with_options_in(
        ns,
        m,
        None,
        crate::netlink_route::ReplyOptions {
            net_admin: true,
            ..Default::default()
        },
    )
    .unwrap_or_default()
}

/// The errno of the first `NLMSG_ERROR` (0 for an ACK).
fn errno_of(replies: &[Vec<u8>]) -> Option<i32> {
    replies.iter().find_map(|r| {
        (r.len() >= 20 && u16::from_ne_bytes([r[4], r[5]]) == 2)
            .then(|| -i32::from_ne_bytes([r[16], r[17], r[18], r[19]]))
    })
}

fn nla(ty: u16, data: &[u8]) -> Vec<u8> {
    let mut v = Vec::new();
    v.extend_from_slice(&((4 + data.len()) as u16).to_ne_bytes());
    v.extend_from_slice(&ty.to_ne_bytes());
    v.extend_from_slice(data);
    v.resize((v.len() + 3) & !3, 0);
    v
}

/// The attributes of `raw`.
fn attrs(raw: &[u8]) -> Vec<(u16, Vec<u8>)> {
    let mut out = Vec::new();
    let mut off = 0;
    while off + 4 <= raw.len() {
        let len = usize::from(u16::from_ne_bytes([raw[off], raw[off + 1]]));
        if len < 4 || off + len > raw.len() {
            break;
        }
        let ty = u16::from_ne_bytes([raw[off + 2], raw[off + 3]]) & 0x3fff;
        out.push((ty, raw[off + 4..off + len].to_vec()));
        off += (len + 3) & !3;
    }
    out
}

fn attr(raw: &[u8], ty: u16) -> Option<Vec<u8>> {
    attrs(raw)
        .into_iter()
        .find(|(t, _)| *t == ty)
        .map(|(_, v)| v)
}

/// `IFLA_INFO_DATA` of `type xfrm [link L] [if_id I] [external]`.
fn xdata(if_id: Option<u32>, link: Option<u32>, md: bool) -> Vec<u8> {
    let mut d = Vec::new();
    if let Some(l) = link {
        d.extend(nla(IFLA_XFRM_LINK, &l.to_ne_bytes()));
    }
    if let Some(i) = if_id {
        d.extend(nla(IFLA_XFRM_IF_ID, &i.to_ne_bytes()));
    }
    if md {
        d.extend(nla(IFLA_XFRM_COLLECT_METADATA, &[]));
    }
    d
}

/// `RTM_NEWLINK` for `name` with `IFLA_LINKINFO { kind xfrm, data }`:
/// `ip link add` (`create`) or `ip link set … type xfrm …`.
fn newlink(ns: u64, name: &str, data: &[u8], create: bool, mtu: Option<u32>) -> Option<i32> {
    let mut p = vec![0u8; 16];
    let mut n = Vec::from(name.as_bytes());
    n.push(0);
    p.extend(nla(3, &n));
    if let Some(m) = mtu {
        p.extend(nla(4, &m.to_ne_bytes()));
    }
    let mut info = nla(1, b"xfrm\0");
    info.extend(nla(2, data));
    p.extend(nla(18, &info));
    let flags = if create { 1 | 4 | 0x200 | 0x400 } else { 1 | 4 };
    errno_of(&rtnl_in(ns, &nl_msg(16, flags, &p)))
}

fn link_add(ns: u64, name: &str, data: &[u8]) -> Option<i32> {
    newlink(ns, name, data, true, None)
}

fn link_change(ns: u64, name: &str, data: &[u8]) -> Option<i32> {
    newlink(ns, name, data, false, None)
}

/// `ip link del <name>`.
fn link_del(ns: u64, name: &str) -> Option<i32> {
    let mut p = vec![0u8; 16];
    let mut n = Vec::from(name.as_bytes());
    n.push(0);
    p.extend(nla(3, &n));
    errno_of(&rtnl_in(ns, &nl_msg(17, 1 | 4, &p)))
}

/// The `IFLA_INFO_DATA` a dump reports for `name`, after checking
/// `IFLA_LINK` and the kind.
fn dumped(name: &str, link: u32) -> Result<Vec<u8>, &'static str> {
    let dev = crate::iface::lookup(name).ok_or("no device")?;
    let nets = (dev.net_ns_id, dev.net_ns_id);
    let raw = crate::netlink_route::link_ops::fill_link(name, dev.ifindex, nets, true);
    check!(
        attr(&raw, 5) == Some(link.to_ne_bytes().to_vec()),
        "IFLA_LINK is the link"
    );
    let info = attr(&raw, 18).ok_or("no IFLA_LINKINFO")?;
    check!(attr(&info, 1).as_deref() == Some(b"xfrm\0"), "kind xfrm");
    attr(&info, 2).ok_or("no IFLA_INFO_DATA")
}

/// Create, change, dump and delete over rtnetlink, with Linux's checks.
fn rtnl() -> R {
    let (ns, ns2) = (NS_RTNL, NS_RTNL2);
    // Missing or zero interface ID; collect-metadata with one.
    check!(link_add(ns, "xfrmt0", &[]) == Some(EINVAL), "no if_id");
    check!(
        link_add(ns, "xfrmt0", &xdata(Some(0), None, false)) == Some(EINVAL),
        "if_id 0"
    );
    check!(
        link_add(ns, "xfrmt0", &xdata(Some(5), None, true)) == Some(EINVAL),
        "external with an if_id"
    );
    check!(
        link_add(ns, "xfrmt0", &xdata(None, Some(1), true)) == Some(EINVAL),
        "external with a link"
    );
    // The attribute policy.
    check!(
        link_add(ns, "xfrmt0", &nla(IFLA_XFRM_IF_ID, &[5, 0])) == Some(ERANGE),
        "short IFLA_XFRM_IF_ID"
    );
    let mut bad = xdata(Some(5), None, false);
    bad.extend(nla(IFLA_XFRM_COLLECT_METADATA, &[1, 0, 0, 0]));
    check!(
        link_add(ns, "xfrmt0", &bad) == Some(ERANGE),
        "IFLA_XFRM_COLLECT_METADATA with a payload"
    );
    check!(
        newlink(ns, "xfrmt0", &xdata(Some(5), None, false), true, Some(67)) == Some(EINVAL),
        "MTU under ETH_MIN_MTU"
    );
    check!(
        crate::iface::lookup("xfrmt0").is_none(),
        "refused but created"
    );

    // Created, with an unknown attribute skipped.
    let mut data = xdata(Some(5), None, false);
    data.extend(nla(9, &[0; 4]));
    check!(link_add(ns, "xfrmt0", &data) == Some(0), "ip link add");
    let d = crate::iface::lookup("xfrmt0").ok_or("no device")?;
    check!(
        d.net_ns_id == ns && d.mtu == 1500,
        "in the sender's namespace, MTU 1500"
    );
    check!(
        dev::parms("xfrmt0")
            == Some(XfrmIfParms {
                link: 0,
                if_id: 5,
                collect_md: false
            }),
        "parameters"
    );
    let info = dumped("xfrmt0", 0)?;
    check!(
        attr(&info, IFLA_XFRM_LINK) == Some(0u32.to_ne_bytes().to_vec())
            && attr(&info, IFLA_XFRM_IF_ID) == Some(5u32.to_ne_bytes().to_vec())
            && attr(&info, IFLA_XFRM_COLLECT_METADATA).is_none(),
        "IFLA_INFO_DATA"
    );
    check!(
        link_add(ns, "xfrmt1", &xdata(Some(5), None, false)) == Some(EEXIST),
        "second interface with an if_id"
    );
    check!(
        link_add(ns, "xfrmt0", &xdata(Some(8), None, false)) == Some(EEXIST),
        "name taken"
    );
    // Another namespace has its own interface IDs.
    check!(
        link_add(ns2, "xfrmt4", &xdata(Some(5), None, false)) == Some(0),
        "same if_id in another namespace"
    );

    // One collect-metadata interface per namespace.
    check!(
        link_add(ns, "xfrmt2", &xdata(None, None, true)) == Some(0),
        "external"
    );
    check!(
        link_add(ns, "xfrmt3", &xdata(None, None, true)) == Some(EEXIST),
        "second external"
    );
    let info = dumped("xfrmt2", 0)?;
    check!(
        attr(&info, IFLA_XFRM_IF_ID) == Some(0u32.to_ne_bytes().to_vec())
            && attr(&info, IFLA_XFRM_COLLECT_METADATA) == Some(Vec::new()),
        "external IFLA_INFO_DATA"
    );

    // changelink.
    check!(
        link_change(ns, "xfrmt0", &xdata(Some(6), None, false)) == Some(0),
        "change if_id"
    );
    check!(
        dev::parms("xfrmt0").map(|p| p.if_id) == Some(6),
        "if_id changed"
    );
    check!(
        link_change(ns, "xfrmt0", &xdata(Some(0), None, false)) == Some(EINVAL),
        "change to if_id 0"
    );
    check!(
        link_change(ns, "xfrmt0", &xdata(Some(7), Some(1), false)) == Some(EINVAL),
        "change link"
    );
    check!(
        link_change(ns, "xfrmt0", &xdata(Some(7), None, true)) == Some(EINVAL),
        "change to external"
    );
    check!(
        link_change(ns, "xfrmt2", &xdata(Some(7), None, false)) == Some(EINVAL),
        "change external"
    );
    check!(
        link_add(ns, "xfrmt1", &xdata(Some(7), None, false)) == Some(0),
        "if_id 7"
    );
    check!(
        link_change(ns, "xfrmt0", &xdata(Some(7), None, false)) == Some(EEXIST),
        "change to a used if_id"
    );
    check!(
        dev::parms("xfrmt0").map(|p| p.if_id) == Some(6),
        "refused change applied"
    );

    // Delete, and the interface ID is free again.
    check!(link_del(ns, "xfrmt1") == Some(0), "ip link del");
    check!(
        !dev::is_xfrmi("xfrmt1") && crate::iface::lookup("xfrmt1").is_none(),
        "deleted"
    );
    check!(
        link_add(ns, "xfrmt1", &xdata(Some(7), None, false)) == Some(0),
        "if_id reused"
    );

    // An interface moved away goes with the namespace of its SAs; the
    // ones in a namespace go with it.
    crate::iface::dev_change_net_namespace("xfrmt4", ns).map_err(|_| "move")?;
    check!(
        dev::is_xfrmi("xfrmt4"),
        "a namespace move destroyed the interface"
    );
    crate::release_network_namespace(ns2);
    check!(
        crate::iface::lookup("xfrmt4").is_none() && !dev::is_xfrmi("xfrmt4"),
        "interface outlived the namespace of its SAs"
    );
    crate::release_network_namespace(ns);
    for n in ["xfrmt0", "xfrmt1", "xfrmt2"] {
        check!(
            crate::iface::lookup(n).is_none() && !dev::is_xfrmi(n),
            "interface outlived its namespace"
        );
    }
    Ok(())
}

fn smoke_xfrm_interface_rtnl() -> TestResult {
    crate::create_network_namespace(NS_RTNL);
    crate::create_network_namespace(NS_RTNL2);
    let r = rtnl();
    crate::release_network_namespace(NS_RTNL);
    crate::release_network_namespace(NS_RTNL2);
    for n in ["xfrmt0", "xfrmt1", "xfrmt2", "xfrmt3", "xfrmt4"] {
        if crate::iface::lookup(n).is_some() {
            crate::iface::unregister(n);
        }
    }
    r.map_or_else(TestResult::Fail, |()| TestResult::Pass)
}
kernel_test_in!("net/ipsec", smoke_xfrm_interface_rtnl);

// ── the wire ────────────────────────────────────────────────────────────

static WIRE: SharedRegistryLock<Vec<(u64, Vec<u8>)>> = SharedRegistryLock::new(Vec::new());

fn wire_send(cookie: u64, frame: &[u8], _: crate::TxMeta) -> Result<(), ()> {
    WIRE.lock().push((cookie, frame.to_vec()));
    Ok(())
}

/// One end: a lower device on the wire and an xfrm interface.
struct Side {
    ns: u64,
    cookie: u64,
    lower: String,
    mac: [u8; 6],
    outer: [u8; 4],
    inner: [u8; 4],
    xfi: &'static str,
}

impl Side {
    fn new(ns: u64, tag: u8, xfi: &'static str) -> Result<Self, &'static str> {
        crate::create_network_namespace(ns);
        let mac = [2, 0x78, 0x66, 0x69, 0, tag];
        let cookie = 0x0058_4600 + u64::from(tag);
        let lower = crate::iface::register_with_context("xft%d", mac, cookie, wire_send);
        crate::iface::set_mtu(&lower, 1500);
        crate::iface::set_link_metadata(&lower, true, None, None);
        crate::iface::dev_change_net_namespace(&lower, ns).map_err(|_| "move lower")?;
        crate::iface::try_set_link_state(&lower, true).map_err(|_| "lower up")?;
        let outer = [192, 0, 2, tag];
        crate::iface::add_addr(&lower, outer, 24);
        Ok(Self {
            ns,
            cookie,
            lower,
            mac,
            outer,
            inner: [10, 42, 0, tag],
            xfi,
        })
    }
}

/// Move every frame on the wire to the other side's lower device until
/// the wire is quiet; `corrupt` flips the last byte of the frames `a`
/// receives.
fn pump(a: &Side, b: &Side, corrupt: bool) {
    for _ in 0..16 {
        let frames: Vec<(u64, Vec<u8>)> = core::mem::take(&mut *WIRE.lock());
        if frames.is_empty() {
            return;
        }
        for (cookie, mut f) in frames {
            let to = if cookie == a.cookie {
                &b.lower
            } else {
                if corrupt {
                    if let Some(l) = f.last_mut() {
                        *l ^= 0x5a;
                    }
                }
                &a.lower
            };
            crate::tcp_stack::rx_handler(to, &mut f);
        }
    }
}

fn stats(name: &str) -> Result<crate::iface::IfaceCounterSnapshot, &'static str> {
    crate::iface::lookup(name)
        .map(|d| d.stats)
        .ok_or("interface gone")
}

fn u32b(v: u32) -> [u8; 4] {
    v.to_ne_bytes()
}

/// An IPv4 policy for 10.42.0.0/24 ↔ 10.42.0.0/24 (`dir`) through an
/// ESP tunnel `src` → `dst`, for interface ID `IF_ID`.
fn policy(ns: u64, dir: u8, sel_d: ([u8; 4], u8), src: [u8; 4], dst: [u8; 4]) -> i32 {
    let p = UserpolicyInfo {
        sel: Selector {
            family: AF_INET,
            saddr: super::selector::a4([10, 42, 0, 0]),
            prefixlen_s: 24,
            daddr: super::selector::a4(sel_d.0),
            prefixlen_d: sel_d.1,
            ..Default::default()
        },
        lft: LifetimeCfg::default(),
        priority: 10,
        dir,
        action: XFRM_POLICY_ALLOW,
        ..Default::default()
    };
    let mut b = vec![0u8; USERPOLICY_INFO_LEN];
    p.write(&mut b);
    let t = tmpls(&[tmpl(AF_INET, IPPROTO_ESP, XFRM_MODE_TUNNEL, &src, &dst, 1)]);
    errno(&req(
        ns,
        &msg(
            XFRM_MSG_NEWPOLICY,
            NLM_F_ACK,
            &b,
            &[(XFRMA_TMPL, &t), (XFRMA_IF_ID, &u32b(IF_ID))],
        ),
    ))
}

/// An ESP (AES-GCM) tunnel SA `src` → `dst` for interface ID `IF_ID`.
fn esp_sa(ns: u64, spi: u32, src: [u8; 4], dst: [u8; 4]) -> i32 {
    let info = sa(
        IPPROTO_ESP,
        spi,
        XFRM_MODE_TUNNEL,
        AF_INET,
        &src,
        &dst,
        32,
        0,
    );
    let aead = alg("rfc4106(gcm(aes))", &KEY, Some(128));
    add_sa(
        ns,
        &info,
        &[(XFRMA_ALG_AEAD, &aead), (XFRMA_IF_ID, &u32b(IF_ID))],
    )
}

/// The xfrm interface of `me` (created in `me.ns`), up with its inner
/// address, and the SAs and policies of `me` towards `other`.
fn configure(me: &Side, other: &Side, spi_out: u32, spi_in: u32) -> R {
    check!(
        link_add(me.ns, me.xfi, &xdata(Some(IF_ID), None, false)) == Some(0),
        "ip link add type xfrm"
    );
    crate::iface::try_set_link_state(me.xfi, true).map_err(|_| "xfrm up")?;
    crate::iface::add_addr(me.xfi, me.inner, 24);
    crate::arp_cache::insert(&me.lower, other.outer, other.mac);
    check!(
        esp_sa(me.ns, spi_out, me.outer, other.outer) == 0
            && esp_sa(me.ns, spi_in, other.outer, me.outer) == 0,
        "SAs"
    );
    check!(
        policy(
            me.ns,
            XFRM_POLICY_OUT,
            ([10, 42, 0, 0], 24),
            me.outer,
            other.outer
        ) == 0
            && policy(
                me.ns,
                XFRM_POLICY_IN,
                ([10, 42, 0, 0], 24),
                other.outer,
                me.outer
            ) == 0,
        "policies"
    );
    Ok(())
}

fn bind(ns: u64, port: u16) -> Result<alloc::sync::Arc<crate::udp_sock::UdpSocket>, &'static str> {
    crate::udp_sock::udp_bind_in(
        ns,
        crate::udp_sock::SocketAddrV4::new([0; 4], port),
        Default::default(),
    )
    .map_err(|_| "bind")
}

fn send(ns: u64, sport: u16, dst: [u8; 4], dport: u16, m: &[u8]) -> R {
    let opts = crate::udp_sock::UdpOptions::default();
    crate::udp_sock::udp_send_from(
        ns,
        sport,
        crate::udp_sock::SocketAddrV4::new(dst, dport),
        m,
        &opts,
        None,
    )
    .map(|_| ())
    .map_err(|_| "udp send")
}

/// The datagram waiting on `s`, if any.
fn recv(s: &alloc::sync::Arc<crate::udp_sock::UdpSocket>) -> Option<(Vec<u8>, [u8; 4])> {
    let mut buf = [0u8; 2048];
    crate::udp_sock::udp_recv(s, &mut buf)
        .ok()
        .map(|(n, from)| (buf[..n].to_vec(), from.ip))
}

/// A frame for the xfrm interface `name`'s transmit hook.
fn frame(name: &str, ethertype: u16, pkt: &[u8]) -> Result<Vec<u8>, &'static str> {
    let d = crate::iface::lookup(name).ok_or("no device")?;
    let mut f = Vec::with_capacity(14 + pkt.len());
    f.extend_from_slice(&d.mac);
    f.extend_from_slice(&d.mac);
    f.extend_from_slice(&ethertype.to_be_bytes());
    f.extend_from_slice(pkt);
    Ok(f)
}

fn inject(name: &str, ethertype: u16, pkt: &[u8]) -> R {
    let f = frame(name, ethertype, pkt)?;
    crate::iface::lookup(name)
        .ok_or("no device")?
        .xmit(&f)
        .map_err(|_| "xmit")
}

/// Traffic both ways and the error counters.
fn traffic(a: &Side, b: &Side) -> R {
    configure(a, b, 0x1001, 0x2002)?;
    configure(b, a, 0x2002, 0x1001)?;
    let sa = bind(a.ns, 7101)?;
    let sb = bind(b.ns, 7102)?;
    let r = (|| {
        let (ta, rb) = (stats(a.xfi)?, stats(b.xfi)?);
        send(a.ns, 7101, b.inner, 7102, b"through the xfrm interface")?;
        check!(!WIRE.lock().is_empty(), "nothing left A's lower device");
        pump(a, b, false);
        check!(
            recv(&sb) == Some((b"through the xfrm interface".to_vec(), a.inner)),
            "A to B"
        );
        let (ta2, rb2) = (stats(a.xfi)?, stats(b.xfi)?);
        check!(
            ta2.tx_packets == ta.tx_packets + 1 && ta2.tx_bytes == ta.tx_bytes + 28 + 26,
            "A's TX counters"
        );
        check!(
            rb2.rx_packets == rb.rx_packets + 1 && rb2.rx_bytes == rb.rx_bytes + 28 + 26,
            "B's RX counters"
        );

        let (tb, ra) = (stats(b.xfi)?, stats(a.xfi)?);
        send(b.ns, 7102, a.inner, 7101, b"and back")?;
        pump(a, b, false);
        check!(recv(&sa) == Some((b"and back".to_vec(), b.inner)), "B to A");
        check!(
            stats(b.xfi)?.tx_packets == tb.tx_packets + 1
                && stats(a.xfi)?.rx_packets == ra.rx_packets + 1,
            "B to A counters"
        );
        let x = super::tests::state(a.ns, &sa_info(0x1001, a.outer, b.outer))
            .ok_or("A's outbound SA")?;
        check!(x.if_id() == IF_ID, "SA if_id");
        // ESP GCM tunnel: 8 header + 8 IV + 20 outer + 16 ICV; 4-byte
        // blocks; 2 trailer bytes.
        check!(dev::state_mtu(&x, 1500) == 1446, "xfrm_state_mtu");

        // No policy for the destination: tx_carrier_errors.
        let s0 = stats(a.xfi)?;
        inject(a.xfi, 0x0800, &udp4(a.inner, [10, 99, 0, 1], b"nowhere"))?;
        inject(a.xfi, 0x86dd, &udp6(A6, B6, b"nowhere"))?;
        let s1 = stats(a.xfi)?;
        check!(
            s1.tx_carrier == s0.tx_carrier + 2
                && s1.tx_errs == s0.tx_errs + 2
                && s1.tx_drop == s0.tx_drop + 2
                && s1.tx_packets == s0.tx_packets,
            "no policy"
        );
        check!(WIRE.lock().is_empty(), "sent without a policy");

        // A tunnel whose peer is routed back into the interface.
        check!(
            policy(
                a.ns,
                XFRM_POLICY_OUT,
                ([10, 97, 0, 0], 24),
                a.inner,
                [10, 42, 0, 77]
            ) == 0
                && esp_sa(a.ns, 0x3003, a.inner, [10, 42, 0, 77]) == 0,
            "loop policy"
        );
        inject(a.xfi, 0x0800, &udp4(a.inner, [10, 97, 0, 1], b"loop"))?;
        let s2 = stats(a.xfi)?;
        check!(
            s2.tx_colls == s1.tx_colls + 1 && s2.tx_errs == s1.tx_errs + 1,
            "routing loop"
        );
        check!(WIRE.lock().is_empty(), "looped packet sent");

        // Over the bundle's MTU (1446): with DF refused, without sent.
        let big = udp4(a.inner, b.inner, &[0x33; 1462]);
        inject(a.xfi, 0x0800, &big)?;
        let s3 = stats(a.xfi)?;
        check!(
            s3.tx_errs == s2.tx_errs + 1 && s3.tx_packets == s2.tx_packets,
            "DF packet over the MTU"
        );
        check!(WIRE.lock().is_empty(), "DF packet over the MTU sent");
        let mut nodf = big.clone();
        nodf[6] = 0;
        let total = nodf.len();
        super::input::fix_v4(&mut nodf[..20], total, IPPROTO_UDP);
        inject(a.xfi, 0x0800, &nodf)?;
        check!(
            stats(a.xfi)?.tx_packets == s3.tx_packets + 1 && !WIRE.lock().is_empty(),
            "packet over the MTU without DF"
        );
        WIRE.lock().clear();

        // A packet the SA refuses: rx_errors and rx_dropped on the
        // interface.
        let ra = stats(a.xfi)?;
        send(b.ns, 7102, a.inner, 7101, b"corrupted")?;
        pump(a, b, true);
        check!(recv(&sa).is_none(), "corrupted packet delivered");
        let ra2 = stats(a.xfi)?;
        check!(
            ra2.rx_errs == ra.rx_errs + 1
                && ra2.rx_drop == ra.rx_drop + 1
                && ra2.rx_packets == ra.rx_packets,
            "rx errors"
        );

        // An interface that is down receives nothing, and without it the
        // packet fails the inbound policy check.
        crate::iface::try_set_link_state(b.xfi, false).map_err(|_| "down")?;
        let rb = stats(b.xfi)?;
        send(a.ns, 7101, b.inner, 7102, b"down")?;
        check!(!WIRE.lock().is_empty(), "nothing sent");
        pump(a, b, false);
        check!(recv(&sb).is_none(), "delivered without the interface");
        check!(
            stats(b.xfi)?.rx_packets == rb.rx_packets,
            "received while down"
        );
        crate::iface::try_set_link_state(b.xfi, true).map_err(|_| "up")?;
        send(a.ns, 7101, b.inner, 7102, b"up again")?;
        pump(a, b, false);
        check!(
            recv(&sb).map(|(m, _)| m) == Some(b"up again".to_vec()),
            "up again"
        );
        Ok(())
    })();
    crate::udp_sock::udp_close(&sa);
    crate::udp_sock::udp_close(&sb);
    r
}

fn sa_info(spi: u32, src: [u8; 4], dst: [u8; 4]) -> UsersaInfo {
    sa(
        IPPROTO_ESP,
        spi,
        XFRM_MODE_TUNNEL,
        AF_INET,
        &src,
        &dst,
        32,
        0,
    )
}

fn cleanup(sides: &[&Side]) {
    for s in sides {
        crate::release_network_namespace(s.ns);
        if crate::iface::lookup(s.xfi).is_some() {
            crate::iface::unregister(s.xfi);
        }
        crate::iface::unregister(&s.lower);
    }
    WIRE.lock().clear();
}

fn smoke_xfrm_interface_traffic() -> TestResult {
    WIRE.lock().clear();
    let a = match Side::new(NS_A, 1, "xfia") {
        Ok(s) => s,
        Err(e) => return TestResult::Fail(e),
    };
    let b = match Side::new(NS_B, 2, "xfib") {
        Ok(s) => s,
        Err(e) => {
            cleanup(&[&a]);
            return TestResult::Fail(e);
        }
    };
    let r = traffic(&a, &b);
    cleanup(&[&a, &b]);
    r.map_or_else(TestResult::Fail, |()| TestResult::Pass)
}
kernel_test_in!("net/ipsec", smoke_xfrm_interface_traffic);

/// B's interface moved to namespace C: the SAs and policies stay in B,
/// received packets pass B's inbound check and arrive in C, and what C
/// sends is transformed in B.
fn cross_netns(a: &Side, b: &Side) -> R {
    configure(a, b, 0x1001, 0x2002)?;
    configure(b, a, 0x2002, 0x1001)?;
    crate::create_network_namespace(NS_C);
    crate::iface::dev_change_net_namespace(b.xfi, NS_C).map_err(|_| "move")?;
    crate::iface::try_set_link_state(b.xfi, true).map_err(|_| "up in C")?;
    check!(
        crate::iface::lookup(b.xfi).map(|d| d.net_ns_id) == Some(NS_C),
        "not moved"
    );
    let sa = bind(a.ns, 7201)?;
    let sc = bind(NS_C, 7202)?;
    let r = (|| {
        let rc = stats(b.xfi)?;
        send(a.ns, 7201, b.inner, 7202, b"to C")?;
        pump(a, b, false);
        check!(recv(&sc) == Some((b"to C".to_vec(), a.inner)), "A to C");
        check!(stats(b.xfi)?.rx_packets == rc.rx_packets + 1, "C's RX");
        // B's inbound policy decides: without it, the packet is dropped
        // on the interface.
        let (_, pol) = super::net(b.ns)
            .policies()
            .into_iter()
            .find(|(d, _)| *d == XFRM_POLICY_IN)
            .ok_or("B's inbound policy")?;
        let mut id = vec![0u8; USERPOLICY_ID_LEN];
        UserpolicyId {
            index: pol.index(),
            dir: XFRM_POLICY_IN,
            ..Default::default()
        }
        .write(&mut id);
        check!(
            errno(&req(
                b.ns,
                &msg(
                    XFRM_MSG_DELPOLICY,
                    NLM_F_ACK,
                    &id,
                    &[(XFRMA_IF_ID, &u32b(IF_ID))]
                )
            )) == 0,
            "delete B's inbound policy"
        );
        let rc = stats(b.xfi)?;
        send(a.ns, 7201, b.inner, 7202, b"no policy")?;
        pump(a, b, false);
        check!(recv(&sc).is_none(), "delivered without B's inbound policy");
        let rc2 = stats(b.xfi)?;
        check!(
            rc2.rx_errs == rc.rx_errs + 1 && rc2.rx_drop == rc.rx_drop + 1,
            "cross-namespace policy failure counters"
        );
        // C sends; B transforms.
        send(NS_C, 7202, a.inner, 7201, b"from C")?;
        pump(a, b, false);
        check!(recv(&sa) == Some((b"from C".to_vec(), b.inner)), "C to A");
        Ok(())
    })();
    crate::udp_sock::udp_close(&sa);
    crate::udp_sock::udp_close(&sc);
    r?;
    // C going away takes the interface.
    crate::release_network_namespace(NS_C);
    check!(
        crate::iface::lookup(b.xfi).is_none() && !dev::is_xfrmi(b.xfi),
        "interface outlived its namespace"
    );
    Ok(())
}

fn smoke_xfrm_interface_cross_netns() -> TestResult {
    WIRE.lock().clear();
    let a = match Side::new(NS_A, 1, "xfia") {
        Ok(s) => s,
        Err(e) => return TestResult::Fail(e),
    };
    let b = match Side::new(NS_B, 2, "xfib") {
        Ok(s) => s,
        Err(e) => {
            cleanup(&[&a]);
            return TestResult::Fail(e);
        }
    };
    let r = cross_netns(&a, &b);
    crate::release_network_namespace(NS_C);
    cleanup(&[&a, &b]);
    r.map_or_else(TestResult::Fail, |()| TestResult::Pass)
}
kernel_test_in!("net/ipsec", smoke_xfrm_interface_cross_netns);
