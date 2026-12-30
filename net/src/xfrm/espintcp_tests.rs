// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Related Linux source (v7.3-rc4): net/xfrm/espintcp.c, net/ipv4/esp4.c, net/xfrm/xfrm_input.c
// Linux kernel credits: see LICENSES.md.

//! Kernel tests (`net/ipsec/espintcp`) for ESP and IKE over TCP
//! (RFC 8229): two namespaces joined by a captured Ethernet "wire", a
//! kernel-TCP connection between them made an ESP-in-TCP stream on both
//! ends, IKE and ESP messages each way, keepalives, malformed messages,
//! the output path and teardown.

use alloc::string::String;
use alloc::vec::Vec;

use narf_kernel_test::{kernel_test_in, TestResult};
use narf_lib::sync::IrqSafeSpinLock;

use super::espintcp::{self, MSG_DONTWAIT, MSG_PEEK};
use super::output::output_one;
use super::state::*;
use super::tests::{add_sa, alg, errno, msg, req, sa, udp4, NLM_F_ACK};
use super::uapi::*;
use super::Mib;

type R = Result<(), &'static str>;

macro_rules! check {
    ($c:expr, $m:literal) => {
        if !$c {
            return Err($m);
        }
    };
}

const NS_A: u64 = 0x4554_4301;
const NS_B: u64 = 0x4554_4302;
const NS_V: u64 = 0x4554_4303;
const KEY: [u8; 20] = [
    0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x00,
    0xde, 0xad, 0xbe, 0xef,
];
const PORT: u16 = 4500;

static WIRE: IrqSafeSpinLock<Vec<(u64, Vec<u8>)>> = IrqSafeSpinLock::new(Vec::new());

fn wire_send(cookie: u64, frame: &[u8], _: crate::TxMeta) -> Result<(), ()> {
    WIRE.lock().push((cookie, frame.to_vec()));
    Ok(())
}

struct Side {
    ns: u64,
    cookie: u64,
    lower: String,
    mac: [u8; 6],
    addr: [u8; 4],
}

impl Side {
    fn new(ns: u64, tag: u8) -> Result<Self, &'static str> {
        crate::create_network_namespace(ns);
        let mac = [2, 0x65, 0x74, 0x63, 0, tag];
        let cookie = 0x0045_5400 + u64::from(tag);
        let lower = crate::iface::register_with_context("ett%d", mac, cookie, wire_send);
        crate::iface::set_mtu(&lower, 1500);
        crate::iface::set_link_metadata(&lower, true, None, None);
        crate::iface::dev_change_net_namespace(&lower, ns).map_err(|_| "move lower")?;
        crate::iface::try_set_link_state(&lower, true).map_err(|_| "lower up")?;
        let addr = [192, 0, 2, tag];
        crate::iface::add_addr(&lower, addr, 24);
        Ok(Self {
            ns,
            cookie,
            lower,
            mac,
            addr,
        })
    }
}

/// Move frames across the wire until it is quiet.
fn pump(a: &Side, b: &Side) {
    for _ in 0..64 {
        let frames: Vec<(u64, Vec<u8>)> = core::mem::take(&mut *WIRE.lock());
        if frames.is_empty() {
            return;
        }
        for (cookie, mut f) in frames {
            let to = if cookie == a.cookie {
                &b.lower
            } else {
                &a.lower
            };
            crate::tcp_stack::rx_handler(to, &mut f);
        }
    }
}

fn cleanup(sides: &[&Side], tcbs: &[u32]) {
    for &t in tcbs {
        espintcp::detach(t);
        let _ = crate::tcp::core::close_linger(t, true);
    }
    for s in sides {
        super::remove_namespace(s.ns);
        crate::release_network_namespace(s.ns);
        crate::iface::unregister(&s.lower);
    }
    WIRE.lock().clear();
}

/// A connection from `a` to `b`:`PORT`: `(a's TCB, b's TCB, a's port)`.
fn connect(a: &Side, b: &Side) -> Result<(u32, u32, u16), &'static str> {
    let l = crate::tcp::core::listen_in(b.ns, b.addr, PORT, 8).map_err(|_| "listen")?;
    let ta = crate::tcp::core::connect_start_in(a.ns, b.addr, PORT, Default::default());
    pump(a, b);
    let tb = crate::tcp::core::accept(l).ok().flatten();
    let _ = crate::tcp::core::close(l);
    let ta = ta.map_err(|_| "connect")?;
    let ports = crate::tcp::core::endpoints(ta).map(|(_, aport, _, _)| aport);
    match (tb, ports) {
        (Some(tb), Some(aport)) => Ok((ta, tb, aport)),
        (tb, _) => {
            cleanup(&[], &[ta]);
            if let Some(tb) = tb {
                cleanup(&[], &[tb]);
            }
            Err("accept")
        }
    }
}

/// An AES-GCM ESP SA `src` → `dst` with `TCP_ENCAP_ESPINTCP` ports.
fn tcp_sa(ns: u64, spi: u32, src: [u8; 4], dst: [u8; 4], sport: u16, dport: u16) -> i32 {
    let info = sa(
        IPPROTO_ESP,
        spi,
        XFRM_MODE_TRANSPORT,
        AF_INET,
        &src,
        &dst,
        32,
        0,
    );
    let aead = alg("rfc4106(gcm(aes))", &KEY, Some(128));
    let mut e = alloc::vec![0u8; ENCAP_TMPL_LEN];
    EncapTmpl {
        encap_type: TCP_ENCAP_ESPINTCP,
        sport,
        dport,
        oa: [0; 16],
    }
    .write(&mut e);
    add_sa(ns, &info, &[(XFRMA_ALG_AEAD, &aead), (XFRMA_ENCAP, &e)])
}

fn traffic(a: &Side, b: &Side, ta: u32, tb: u32, aport: u16) -> R {
    // `TCP_NODELAY`: the small sends below must not wait for an ACK that the
    // other end delays.
    check!(
        crate::tcp::core::setsockopt_int(ta, crate::tcp::core::TCP_NODELAY, 1).is_ok(),
        "TCP_NODELAY"
    );
    // Attach both ends (`setsockopt(TCP_ULP, "espintcp")`).
    check!(espintcp::attach(a.ns, ta).is_ok(), "attach A");
    check!(espintcp::attach(b.ns, tb).is_ok(), "attach B");
    check!(espintcp::attach(b.ns, tb) == Err(EEXIST), "attach twice");
    check!(
        !crate::tcp::core::poll_state(tb).readable,
        "nothing to read yet"
    );

    // IKE: framed by `send`, one message per `recv`, marker included.
    let mut ike = alloc::vec![0u8, 0, 0, 0];
    ike.extend_from_slice(b"IKE_SA_INIT over TCP");
    check!(
        espintcp::send(ta, &ike, MSG_DONTWAIT) == Ok(ike.len()),
        "IKE send"
    );
    check!(
        espintcp::send(ta, &ike, MSG_PEEK) == Err(EOPNOTSUPP),
        "send flags"
    );
    check!(
        espintcp::send(ta, &alloc::vec![0; espintcp::MAX_ESPINTCP_MSG + 1], 0) == Err(EMSGSIZE),
        "send: too long"
    );
    pump(a, b);
    check!(crate::tcp::core::poll_state(tb).readable, "IKE readable");
    let mut buf = [0u8; 8];
    check!(
        espintcp::recv(tb, &mut buf, MSG_PEEK) == Ok((8, ike.len())),
        "peek: truncated, full length"
    );
    let mut big = [0u8; 256];
    check!(
        espintcp::recv(tb, &mut big, 0) == Ok((ike.len(), ike.len()))
            && big[..ike.len()] == ike[..],
        "IKE message with its marker"
    );
    check!(
        espintcp::recv(tb, &mut big, 0) == Err(EAGAIN),
        "one message"
    );

    // A keepalive is dropped; a short message counts XfrmInHdrError.
    let nb = super::net(b.ns);
    let hdr_err = nb.stat(Mib::InHdrError);
    check!(
        crate::tcp::core::send_errno(ta, &[0, 3, 0xff]).is_ok(),
        "keepalive"
    );
    check!(
        crate::tcp::core::send_errno(ta, &[0, 6, 1, 2, 3, 4]).is_ok(),
        "short"
    );
    // A message split across segments waits for its end.
    let mut split = alloc::vec![0u8, 10, 0, 0, 0, 0];
    split.extend_from_slice(b"abcd");
    check!(
        crate::tcp::core::send_errno(ta, &split[..3]).is_ok(),
        "split head"
    );
    pump(a, b);
    check!(
        nb.stat(Mib::InHdrError) == hdr_err + 1,
        "short message: XfrmInHdrError, keepalive: nothing"
    );
    check!(
        espintcp::recv(tb, &mut big, 0) == Err(EAGAIN),
        "half a message"
    );
    check!(
        crate::tcp::core::send_errno(ta, &split[3..]).is_ok(),
        "split tail"
    );
    pump(a, b);
    check!(
        espintcp::recv(tb, &mut big, 0) == Ok((8, 8)) && big[4..8] == *b"abcd",
        "reassembled IKE message"
    );

    // ESP: A's SA sends over the connection, B's decrypts and delivers.
    check!(
        tcp_sa(a.ns, 0x7001, a.addr, b.addr, aport, PORT) == 0,
        "A's SA"
    );
    check!(
        tcp_sa(b.ns, 0x7001, a.addr, b.addr, aport, PORT) == 0,
        "B's SA"
    );
    let xa = super::net(a.ns)
        .state_lookup(
            &super::tests::addr(&b.addr),
            0x7001,
            IPPROTO_ESP,
            AF_INET,
            0,
        )
        .ok_or("A's SA lookup")?;
    let sock = crate::udp_sock::udp_bind_in(
        b.ns,
        crate::udp_sock::SocketAddrV4::new([0; 4], 2000),
        Default::default(),
    )
    .map_err(|_| "bind")?;
    // In the middle of a round of received frames TCP gets it afterwards
    // (`xfrm_trans_queue_net`).
    let (mut out, mut early) = (Err(Mib::OutError), true);
    crate::softnet::poll_devices(|| {
        out = output_one(&xa, udp4(a.addr, b.addr, b"ESP in TCP"));
        early = !WIRE.lock().is_empty();
        true
    });
    pump(a, b);
    if early {
        crate::udp_sock::udp_close(&sock);
        return Err("TCP sent the packet within the round");
    }
    if !out.as_ref().is_ok_and(Vec::is_empty) {
        crate::udp_sock::udp_close(&sock);
        return Err("the packet did not go to the connection");
    }
    let mut ubuf = [0u8; 64];
    let got = crate::udp_sock::udp_recv(&sock, &mut ubuf);
    crate::udp_sock::udp_close(&sock);
    let got = got.map_err(|_| "no datagram")?;
    check!(&ubuf[..got.0] == b"ESP in TCP", "decrypted and delivered");
    let xb = super::net(b.ns)
        .state_lookup(
            &super::tests::addr(&b.addr),
            0x7001,
            IPPROTO_ESP,
            AF_INET,
            0,
        )
        .ok_or("B's SA lookup")?;
    check!(xb.usersa_info().curlft.packets == 1, "B's SA counted it");
    check!(
        espintcp::recv(tb, &mut big, 0) == Err(EAGAIN),
        "ESP is not IKE"
    );

    // An SA whose ports name no attached connection sends nothing.
    check!(
        tcp_sa(a.ns, 0x7002, a.addr, b.addr, aport + 1, PORT) == 0,
        "stray SA"
    );
    let stray = super::net(a.ns)
        .state_lookup(
            &super::tests::addr(&b.addr),
            0x7002,
            IPPROTO_ESP,
            AF_INET,
            0,
        )
        .ok_or("stray SA lookup")?;
    check!(
        output_one(&stray, udp4(a.addr, b.addr, b"x")) == Err(Mib::OutStateProtoError),
        "no connection: XfrmOutStateProtoError"
    );

    // A length under 2 stops the parser with EINVAL.
    check!(
        crate::tcp::core::send_errno(ta, &[0, 1]).is_ok(),
        "bad length"
    );
    check!(espintcp::send(ta, &ike, MSG_DONTWAIT).is_ok(), "after it");
    pump(a, b);
    check!(
        espintcp::recv(tb, &mut big, 0) == Err(EINVAL),
        "parser error"
    );
    check!(
        espintcp::recv(tb, &mut big, 0) == Err(EAGAIN),
        "parser stopped"
    );

    // Teardown: a detached connection takes no more ESP.
    espintcp::detach(ta);
    check!(!espintcp::attached(ta), "detached");
    check!(
        output_one(&xa, udp4(a.addr, b.addr, b"y")) == Err(Mib::OutStateProtoError),
        "closed: no ESP output"
    );
    check!(espintcp::recv(ta, &mut big, 0) == Err(ENOENT), "no context");
    Ok(())
}

fn smoke_xfrm_espintcp_traffic() -> TestResult {
    WIRE.lock().clear();
    let r = (|| {
        let a = Side::new(NS_A, 1)?;
        let b = Side::new(NS_B, 2).inspect_err(|_| cleanup(&[&a], &[]))?;
        crate::arp_cache::insert(&a.lower, b.addr, b.mac);
        crate::arp_cache::insert(&b.lower, a.addr, a.mac);
        let r = connect(&a, &b).and_then(|(ta, tb, aport)| {
            let r = traffic(&a, &b, ta, tb, aport);
            cleanup(&[], &[ta, tb]);
            r
        });
        cleanup(&[&a, &b], &[]);
        r
    })();
    r.map_or_else(TestResult::Fail, |()| TestResult::Pass)
}
kernel_test_in!("net/ipsec/espintcp", smoke_xfrm_espintcp_traffic);

/// `esp_init_state` / `ah_init_state`: ESP takes ESP-in-UDP and
/// ESP-in-TCP only, AH no encapsulation.
fn smoke_xfrm_espintcp_sa_encap_types() -> TestResult {
    let r = (|| {
        super::remove_namespace(NS_V);
        let a = [192, 0, 2, 1];
        let b = [192, 0, 2, 2];
        check!(tcp_sa(NS_V, 0x10, a, b, 4501, PORT) == 0, "ESP-in-TCP SA");
        for (proto, ty, want) in [
            (IPPROTO_ESP, UDP_ENCAP_ESPINUDP_NON_IKE, EINVAL),
            (IPPROTO_ESP, UDP_ENCAP_L2TPINUDP, EINVAL),
            (IPPROTO_AH, TCP_ENCAP_ESPINTCP, EINVAL),
        ] {
            let info = sa(proto, 0x20, XFRM_MODE_TRANSPORT, AF_INET, &a, &b, 32, 0);
            let mut e = alloc::vec![0u8; ENCAP_TMPL_LEN];
            EncapTmpl {
                encap_type: ty,
                sport: 4501,
                dport: PORT,
                oa: [0; 16],
            }
            .write(&mut e);
            let (kind, data) = if proto == IPPROTO_ESP {
                (XFRMA_ALG_AEAD, alg("rfc4106(gcm(aes))", &KEY, Some(128)))
            } else {
                (XFRMA_ALG_AUTH, alg("hmac(sha1)", &KEY, None))
            };
            let m = msg(
                XFRM_MSG_NEWSA,
                NLM_F_ACK,
                &info.to_vec(),
                &[(kind, &data), (XFRMA_ENCAP, &e)],
            );
            check!(errno(&req(NS_V, &m)) == want, "encapsulation refused");
        }
        Ok(())
    })();
    super::remove_namespace(NS_V);
    r.map_or_else(TestResult::Fail, |()| TestResult::Pass)
}
kernel_test_in!("net/ipsec/espintcp", smoke_xfrm_espintcp_sa_encap_types);
