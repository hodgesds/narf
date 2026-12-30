// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Related Linux source (v7.3-rc4): drivers/net/wireguard/netlink.c,
//   drivers/net/wireguard/device.c
// Linux kernel credits: see LICENSES.md.

//! `wireguard` device and generic-netlink tests (group `net/wireguard`).
//!
//! Two devices in two network namespaces, joined by a captured Ethernet
//! "wire" between one lower device in each: handshake, UDP both ways,
//! an ICMP echo through the tunnel, the inbound source check, endpoint
//! roaming, the cookie exchange under load, persistent keepalive, and
//! what happens to each device when its namespace goes away. The netlink
//! test runs `wg setconf` / `wg show`-shaped requests through the family:
//! every flag, the errno of each malformed request, and a dump split over
//! many messages.

use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec;
use alloc::vec::Vec;

use narf_kernel_test::{kernel_test_in, TestResult};
use narf_lib::sync::IrqSafeSpinLock;
use narf_lib::tcb_arena::TcbArc;

use super::addr::{Endpoint, IpAddr};
use super::allowedips::AllowedIp;
use super::device::{self, WgDevice};
use super::netlink::*;

type R = Result<(), &'static str>;

// ── helpers ─────────────────────────────────────────────────────────────

fn x25519_pub(private: &[u8; 32]) -> [u8; 32] {
    let mut k = *private;
    super::noise::clamp(&mut k);
    narf_crypto::x25519::x25519_public(&k).unwrap_or([0; 32])
}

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

/// One `wireguard` genl request from namespace `ns`.
fn genl(ns: u64, cmd: u8, attrs: &[u8], admin: bool) -> Vec<Vec<u8>> {
    let mut p = vec![cmd, WG_GENL_VERSION, 0, 0];
    p.extend_from_slice(attrs);
    let dump = cmd == WG_CMD_GET_DEVICE;
    let flags = 1 | if dump { 0x300 } else { 4 };
    crate::netlink_generic::build_replies_with_context(
        &nl_msg(WG_GENL_ID, flags, &p),
        Default::default(),
        crate::netlink_generic::RequestContext {
            net_ns_id: ns,
            init_net_admin: admin,
            net_admin: admin,
            ..Default::default()
        },
    )
    .unwrap_or_default()
}

/// The errno of the first `NLMSG_ERROR` (0 for an ACK); `None` if none.
fn errno_of(replies: &[Vec<u8>]) -> Option<i32> {
    replies.iter().find_map(|r| {
        (r.len() >= 20 && u16::from_ne_bytes([r[4], r[5]]) == 2)
            .then(|| -i32::from_ne_bytes([r[16], r[17], r[18], r[19]]))
    })
}

fn set(ns: u64, req: SetDeviceBuilder) -> Option<i32> {
    errno_of(&genl(ns, WG_CMD_SET_DEVICE, &req.build(), true))
}

/// `wg show <dev> dump`: the messages of a GET_DEVICE dump merged; the
/// dump's own error, if it ended with one; the message count.
fn show(ns: u64, name: &str) -> Result<(ParsedDevice, usize), i32> {
    let replies = genl(
        ns,
        WG_CMD_GET_DEVICE,
        &SetDeviceBuilder::default().ifname(name).build(),
        true,
    );
    let mut dev = ParsedDevice::default();
    let mut n = 0;
    for r in &replies {
        let ty = u16::from_ne_bytes([r[4], r[5]]);
        if ty == WG_GENL_ID && r.len() >= 20 {
            dev.merge(&r[20..]);
            n += 1;
        } else if ty == 3 && r.len() >= 20 {
            let e = -i32::from_ne_bytes([r[16], r[17], r[18], r[19]]);
            if e != 0 {
                return Err(e);
            }
        } else if ty == 2 {
            return Err(errno_of(core::slice::from_ref(r)).unwrap_or(0));
        }
    }
    Ok((dev, n))
}

fn rtnl_in(ns: u64, msg: &[u8]) -> Vec<Vec<u8>> {
    crate::netlink_route::build_replies_with_options_in(
        ns,
        msg,
        None,
        crate::netlink_route::ReplyOptions {
            net_admin: true,
            ..Default::default()
        },
    )
    .unwrap_or_default()
}

fn nla(ty: u16, data: &[u8]) -> Vec<u8> {
    let mut v = Vec::new();
    v.extend_from_slice(&((4 + data.len()) as u16).to_ne_bytes());
    v.extend_from_slice(&ty.to_ne_bytes());
    v.extend_from_slice(data);
    v.resize((v.len() + 3) & !3, 0);
    v
}

/// `ip link add <name> type wireguard` in `ns`.
fn ip_link_add(ns: u64, name: &str) -> Option<i32> {
    let mut p = vec![0u8; 16];
    let mut n = Vec::from(name.as_bytes());
    n.push(0);
    p.extend(nla(3, &n));
    p.extend(nla(18, &nla(1, b"wireguard\0")));
    errno_of(&rtnl_in(ns, &nl_msg(16, 1 | 4 | 0x200 | 0x400, &p)))
}

/// `ip link del <name>`.
fn ip_link_del(ns: u64, name: &str) -> Option<i32> {
    let mut p = vec![0u8; 16];
    let mut n = Vec::from(name.as_bytes());
    n.push(0);
    p.extend(nla(3, &n));
    errno_of(&rtnl_in(ns, &nl_msg(17, 1 | 4, &p)))
}

fn ipv4_packet(src: [u8; 4], dst: [u8; 4], proto: u8, payload: &[u8]) -> Vec<u8> {
    let tot = 20 + payload.len();
    let mut h = vec![
        0x45,
        0,
        (tot >> 8) as u8,
        tot as u8,
        0x12,
        0x34,
        0,
        0,
        64,
        proto,
        0,
        0,
    ];
    h.extend_from_slice(&src);
    h.extend_from_slice(&dst);
    let mut sum = 0u32;
    for c in h.chunks(2) {
        sum += u32::from(u16::from_be_bytes([c[0], c[1]]));
    }
    while sum > 0xffff {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    let ck = !(sum as u16);
    h[10..12].copy_from_slice(&ck.to_be_bytes());
    h.extend_from_slice(payload);
    h
}

fn icmp_echo(id: u16, seq: u16) -> Vec<u8> {
    let mut m = vec![8, 0, 0, 0];
    m.extend_from_slice(&id.to_be_bytes());
    m.extend_from_slice(&seq.to_be_bytes());
    m.extend_from_slice(&[0x5a; 24]);
    let mut sum = 0u32;
    for c in m.chunks(2) {
        sum += u32::from(u16::from_be_bytes([c[0], c[1]]));
    }
    while sum > 0xffff {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    let ck = !(sum as u16);
    m[2..4].copy_from_slice(&ck.to_be_bytes());
    m
}

// ── the wire ────────────────────────────────────────────────────────────

static WIRE: IrqSafeSpinLock<Vec<(u64, Vec<u8>)>> = IrqSafeSpinLock::new(Vec::new());

fn wire_send(cookie: u64, frame: &[u8], _: crate::TxMeta) -> Result<(), ()> {
    WIRE.lock().push((cookie, frame.to_vec()));
    Ok(())
}

/// One end of the test topology.
#[derive(Debug)]
struct Side {
    ns: u64,
    cookie: u64,
    lower: String,
    mac: [u8; 6],
    outer: [u8; 4],
    inner: [u8; 4],
    port: u16,
    wg: String,
    dev: Option<TcbArc<WgDevice>>,
    private: [u8; 32],
    public: [u8; 32],
}

impl Side {
    fn new(ns: u64, cookie: u64, tag: u8, port: u16) -> Result<Self, &'static str> {
        crate::create_network_namespace(ns);
        let mac = [2, 0x77, 0x67, 0, 0, tag];
        let lower = crate::iface::register_with_context("wgt%d", mac, cookie, wire_send);
        crate::iface::set_mtu(&lower, 1500);
        crate::iface::set_link_metadata(&lower, true, None, None);
        crate::iface::dev_change_net_namespace(&lower, ns).map_err(|_| "move lower")?;
        crate::iface::try_set_link_state(&lower, true).map_err(|_| "lower up")?;
        let outer = [192, 0, 2, tag];
        crate::iface::add_addr(&lower, outer, 24);
        let private = [tag; 32];
        let wg = alloc::format!("wgk{tag}");
        Ok(Self {
            ns,
            cookie,
            lower,
            mac,
            outer,
            inner: [10, 0, 0, tag],
            port,
            wg,
            dev: None,
            private,
            public: x25519_pub(&[tag; 32]),
        })
    }

    fn dev(&self) -> Result<&TcbArc<WgDevice>, &'static str> {
        self.dev.as_ref().ok_or("no device")
    }

    fn peer(&self) -> Result<TcbArc<device::Peer>, &'static str> {
        self.dev()?.peers().into_iter().next().ok_or("no peer")
    }
}

/// Move every frame on the wire to the other side's lower device, and run
/// the handshakes that queued, until the wire is quiet.
fn pump(a: &Side, b: &Side) {
    for _ in 0..64 {
        let frames: Vec<(u64, Vec<u8>)> = core::mem::take(&mut *WIRE.lock());
        if frames.is_empty() {
            device::process_handshake_queue();
            if WIRE.lock().is_empty() {
                return;
            }
            continue;
        }
        for (cookie, mut f) in frames {
            let to = if cookie == a.cookie {
                &b.lower
            } else {
                &a.lower
            };
            crate::tcp_stack::rx_handler(to, &mut f);
        }
        device::process_handshake_queue();
    }
}

/// `wg set <dev> private-key … listen-port … peer <other> endpoint …
/// allowed-ips <other inner>/32`, the interface up with its inner address.
fn configure(me: &mut Side, other: &Side) -> R {
    if ip_link_add(me.ns, &me.wg) != Some(0) {
        return Err("ip link add type wireguard");
    }
    me.dev = Some(device::by_name_in(me.ns, &me.wg).ok_or("device not in its namespace")?);
    let req = SetDeviceBuilder::default()
        .ifname(&me.wg)
        .private_key(&me.private)
        .listen_port(me.port)
        .peer(
            PeerBuilder::new(&other.public)
                .endpoint(&Endpoint::new(IpAddr::V4(other.outer), other.port))
                .allowed_ip(AllowedIp::V4(other.inner, 32), false),
        );
    if set(me.ns, req) != Some(0) {
        return Err("wg set");
    }
    crate::iface::try_set_link_state(&me.wg, true).map_err(|_| "wg up")?;
    crate::iface::add_addr(&me.wg, me.inner, 24);
    crate::arp_cache::insert(&me.lower, other.outer, other.mac);
    Ok(())
}

fn udp_roundtrip(
    a: &Side,
    b: &Side,
    sa: &Arc<crate::udp_sock::UdpSocket>,
    sb: &Arc<crate::udp_sock::UdpSocket>,
    msg: &[u8],
) -> R {
    let opts = crate::udp_sock::UdpOptions::default();
    crate::udp_sock::udp_send_from(
        a.ns,
        sa.local.port,
        crate::udp_sock::SocketAddrV4::new(b.inner, sb.local.port),
        msg,
        &opts,
        None,
    )
    .map_err(|_| "udp send")?;
    pump(a, b);
    let mut buf = [0u8; 256];
    let (n, from) =
        crate::udp_sock::udp_recv(sb, &mut buf).map_err(|_| "nothing came through the tunnel")?;
    if &buf[..n] != msg || from.ip != a.inner || from.port != sa.local.port {
        return Err("wrong datagram through the tunnel");
    }
    Ok(())
}

fn tunnel(a: &mut Side, b: &mut Side) -> R {
    configure(a, b)?;
    configure(b, a)?;
    if crate::iface::lookup(&a.wg).map(|d| d.net_ns_id) != Some(a.ns) {
        return Err("device created outside the sender's namespace");
    }
    let sa = crate::udp_sock::udp_bind_in(
        a.ns,
        crate::udp_sock::SocketAddrV4::new([0; 4], 7001),
        Default::default(),
    )
    .map_err(|_| "bind a")?;
    let sb = crate::udp_sock::udp_bind_in(
        b.ns,
        crate::udp_sock::SocketAddrV4::new([0; 4], 7002),
        Default::default(),
    )
    .map_err(|_| "bind b")?;
    let r = (|| {
        // The first datagram waits for the handshake, then goes.
        udp_roundtrip(a, b, &sa, &sb, b"hello through wireguard")?;
        udp_roundtrip(b, a, &sb, &sa, b"and back")?;
        let (pa, pb) = (a.peer()?, b.peer()?);
        if !pa.has_current_session() || !pb.has_current_session() {
            return Err("no session after the exchange");
        }
        if pa.last_handshake() == (0, 0) || pb.last_handshake() == (0, 0) {
            return Err("last handshake time not set");
        }

        // A ping: the echo request goes through the tunnel and B's stack
        // answers it through the tunnel.
        let (rx_a, rx_b) = (pa.rx_bytes(), pb.rx_bytes());
        device::xmit_packet(
            a.dev()?,
            &ipv4_packet(a.inner, b.inner, 1, &icmp_echo(7, 1)),
        );
        pump(a, b);
        if pb.rx_bytes() <= rx_b || pa.rx_bytes() <= rx_a {
            return Err("ping did not cross the tunnel both ways");
        }

        // Inbound source check: B sends with a source A did not allow for
        // it; A drops it as an rx error.
        let errs = crate::iface::lookup(&a.wg)
            .map(|d| d.stats.rx_errs)
            .unwrap_or(0);
        device::xmit_packet(
            b.dev()?,
            &ipv4_packet([10, 0, 0, 99], a.inner, 17, &[0; 16]),
        );
        pump(a, b);
        let errs2 = crate::iface::lookup(&a.wg)
            .map(|d| d.stats.rx_errs)
            .unwrap_or(0);
        if errs2 != errs + 1 {
            return Err("unallowed inner source was not dropped");
        }

        // Roaming: B moves to another port; A follows the authenticated
        // packet's source.
        if set(
            b.ns,
            SetDeviceBuilder::default()
                .ifname(&b.wg)
                .listen_port(b.port + 100),
        ) != Some(0)
        {
            return Err("change listen port");
        }
        udp_roundtrip(b, a, &sb, &sa, b"from a new port")?;
        if pa.endpoint().map(|e| e.port) != Some(b.port + 100) {
            return Err("endpoint did not roam");
        }
        let (show_a, _) = show(a.ns, &a.wg).map_err(|_| "show")?;
        let p = show_a.peers.first().ok_or("show: no peer")?;
        if p.endpoint.map(|e| e.port) != Some(b.port + 100)
            || p.rx_bytes.unwrap_or(0) == 0
            || p.tx_bytes.unwrap_or(0) == 0
            || p.last_handshake.unwrap_or((0, 0)).0 == 0
            || show_a.listen_port != Some(a.port)
        {
            return Err("wg show after traffic");
        }

        // Persistent keepalive: turning it on sends one at once.
        let rx_b = pb.rx_bytes();
        let req = SetDeviceBuilder::default()
            .ifname(&a.wg)
            .peer(PeerBuilder::new(&b.public).persistent_keepalive(25));
        if set(a.ns, req) != Some(0) {
            return Err("persistent keepalive");
        }
        pump(a, b);
        if pb.rx_bytes() != rx_b + 32 {
            return Err("no keepalive after enabling persistent keepalive");
        }
        let req = SetDeviceBuilder::default()
            .ifname(&a.wg)
            .peer(PeerBuilder::new(&b.public).persistent_keepalive(0));
        if set(a.ns, req) != Some(0) {
            return Err("persistent keepalive off");
        }

        // Under load: the responder answers a fresh initiation with a
        // cookie reply; the retransmission carries mac2 and completes.
        for s in [&*a, &*b] {
            crate::iface::try_set_link_state(&s.wg, false).map_err(|_| "down")?;
            crate::iface::try_set_link_state(&s.wg, true).map_err(|_| "up")?;
        }
        pump(a, b);
        if pa.has_current_session() {
            return Err("sessions survived down/up");
        }
        b.dev()?.__force_under_load_for_test(60_000_000_000);
        let opts = crate::udp_sock::UdpOptions::default();
        crate::udp_sock::udp_send_from(
            a.ns,
            7001,
            crate::udp_sock::SocketAddrV4::new(b.inner, 7002),
            b"under load",
            &opts,
            None,
        )
        .map_err(|_| "send under load")?;
        pump(a, b);
        if pa.has_current_session() || !pa.has_cookie() || pa.staged_len() != 1 {
            return Err("under load: no cookie reply, or a session without mac2");
        }
        device::__advance_clock_for_test(super::timers::REKEY_TIMEOUT_NS + 400_000_000);
        device::tick_all(a.dev()?, device::now_ns());
        pump(a, b);
        b.dev()?.__force_under_load_for_test(0);
        if !pa.has_current_session() {
            return Err("under load: the retransmission with mac2 did not complete");
        }
        let mut buf = [0u8; 64];
        let (n, _) = crate::udp_sock::udp_recv(&sb, &mut buf).map_err(|_| "staged packet lost")?;
        if &buf[..n] != b"under load" {
            return Err("wrong staged packet");
        }

        // A copied machine sends nothing more on the sessions it came with.
        device::expire_all_sessions();
        if pa.has_current_session() || pb.has_current_session() {
            return Err("a session was kept for a copied machine");
        }
        // The next packet starts a handshake at once, and one that is under way
        // when the machine is copied ends in no session.
        device::__advance_clock_for_test(100_000_000);
        crate::udp_sock::udp_send_from(
            a.ns,
            7001,
            crate::udp_sock::SocketAddrV4::new(b.inner, 7002),
            b"after a copy",
            &opts,
            None,
        )
        .map_err(|_| "send after a copy")?;
        if WIRE.lock().is_empty() {
            return Err("the last handshake held the next one back after a copy");
        }
        device::expire_all_sessions();
        pump(a, b);
        if pa.has_current_session() {
            return Err("a handshake from before the copy made a session");
        }
        Ok(())
    })();
    if let Ok(d) = b.dev() {
        d.__force_under_load_for_test(0);
    }
    crate::udp_sock::udp_close(&sa);
    crate::udp_sock::udp_close(&sb);
    r
}

/// Namespaces going away: A's device lives in its namespace and goes with
/// it; B's device was moved to init_net first, so it stays, without a
/// socket, and cannot come up.
fn teardown(a: &Side, b: &Side) -> R {
    let (ia, ib) = (a.dev()?.uid, b.dev()?.uid);
    crate::iface::dev_change_net_namespace(&b.wg, 0).map_err(|_| "move b")?;
    if device::by_uid(ib).is_none() {
        return Err("a namespace move destroyed the device");
    }
    if b.dev()?.creating_net() != Some(b.ns) {
        return Err("the socket namespace followed the device");
    }
    crate::release_network_namespace(a.ns);
    crate::release_network_namespace(b.ns);
    if device::by_uid(ia).is_some() || crate::iface::lookup(&a.wg).is_some() {
        return Err("device outlived its namespace");
    }
    if b.dev()?.creating_net().is_some() {
        return Err("socket namespace kept after it went away");
    }
    if crate::iface::try_set_link_state(&b.wg, true).is_ok() {
        return Err("device without a socket namespace came up");
    }
    if ip_link_del(0, &b.wg) != Some(0) || device::by_uid(ib).is_some() {
        return Err("ip link del");
    }
    Ok(())
}

fn smoke_wg_two_namespaces() -> TestResult {
    device::__set_inline_handshakes_for_test(true);
    WIRE.lock().clear();
    let mut a = match Side::new(0x5747_0001, 0x0005_747a, 1, 51820) {
        Ok(s) => s,
        Err(e) => return TestResult::Fail(e),
    };
    let mut b = match Side::new(0x5747_0002, 0x0005_747b, 2, 51821) {
        Ok(s) => s,
        Err(e) => return TestResult::Fail(e),
    };
    let r = tunnel(&mut a, &mut b).and_then(|()| teardown(&a, &b));
    // Whatever failed: nothing outlives the test.
    for s in [&a, &b] {
        crate::release_network_namespace(s.ns);
        if crate::iface::lookup(&s.wg).is_some() {
            let _ = ip_link_del(0, &s.wg);
        }
        crate::iface::unregister(&s.lower);
    }
    WIRE.lock().clear();
    device::__set_inline_handshakes_for_test(false);
    r.map_or_else(TestResult::Fail, |()| TestResult::Pass)
}
kernel_test_in!("net/wireguard", smoke_wg_two_namespaces);

// ── generic netlink ─────────────────────────────────────────────────────

fn netlink(name: &str) -> R {
    let k1 = x25519_pub(&[0x31; 32]);
    let k2 = x25519_pub(&[0x32; 32]);
    let k3 = x25519_pub(&[0x33; 32]);
    let psk = [0x44; 32];
    let dev = device::by_name_in(0, name).ok_or("device")?;
    let index = dev.snapshot(Default::default(), 0).ifindex;
    let base = || SetDeviceBuilder::default().ifname(name);

    // Lookup errors (`lookup_interface`) and permissions.
    if set(0, SetDeviceBuilder::default().fwmark(1)) != Some(53)
        || set(0, base().ifindex(index).fwmark(1)) != Some(53)
        || set(0, SetDeviceBuilder::default().ifname("nowg0")) != Some(19)
        || set(0, SetDeviceBuilder::default().ifname("lo")) != Some(95)
    {
        return Err("lookup_interface errnos");
    }
    if errno_of(&genl(
        0,
        WG_CMD_SET_DEVICE,
        &base().fwmark(1).build(),
        false,
    )) != Some(1)
    {
        return Err("unprivileged set accepted");
    }
    if errno_of(&genl(0, WG_CMD_GET_DEVICE, &base().build(), false)) != Some(1) {
        return Err("unprivileged get accepted");
    }
    // Policy: key lengths, flag masks, protocol version, allowed IPs.
    if set(0, base().raw(WGDEVICE_A_PRIVATE_KEY, &[1; 31])) != Some(22)
        || set(0, base().flags(2)) != Some(22)
        || set(0, base().raw(WGDEVICE_A_LISTEN_PORT, &[1, 2, 3, 4])) != Some(22)
        || set(0, base().peer(PeerBuilder::new(&k1).protocol_version(2))) != Some(96)
        || set(0, base().peer(PeerBuilder::new(&k1).flags(8))) != Some(22)
        || set(
            0,
            base().peer(PeerBuilder::new(&k1).allowed_ip(AllowedIp::V4([10, 0, 0, 0], 33), false)),
        ) != Some(22)
    {
        return Err("policy errnos");
    }
    // The failed request above created k1 before its bad allowed IP, as
    // Linux's does (no rollback); start clean.
    if set(0, base().flags(WGDEVICE_F_REPLACE_PEERS)) != Some(0) || !dev.peers().is_empty() {
        return Err("replace peers");
    }

    // A full configuration.
    let ep1 = Endpoint::new(IpAddr::V4([192, 0, 2, 9]), 51820);
    let ep2 = Endpoint::new(
        IpAddr::V6([0x20, 1, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 9]),
        443,
    );
    let req = base()
        .private_key(&[0x30; 32])
        .listen_port(40000)
        .fwmark(0x77)
        .peer(
            PeerBuilder::new(&k1)
                .preshared_key(&psk)
                .endpoint(&ep1)
                .persistent_keepalive(15)
                .allowed_ip(AllowedIp::V4([10, 1, 0, 0], 16), false)
                .allowed_ip(
                    AllowedIp::V6([0xfd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0], 64),
                    false,
                ),
        )
        .peer(
            PeerBuilder::new(&k2)
                .endpoint(&ep2)
                .allowed_ip(AllowedIp::V4([10, 2, 0, 1], 32), false),
        );
    if set(0, req) != Some(0) {
        return Err("wg setconf");
    }
    let (d, _) = show(0, name).map_err(|_| "show")?;
    let own = x25519_pub(&[0x30; 32]);
    let mut clamped = [0x30; 32];
    super::noise::clamp(&mut clamped);
    if d.ifname.as_deref() != Some(name)
        || d.ifindex != Some(index)
        || d.listen_port != Some(40000)
        || d.fwmark != Some(0x77)
        || d.public_key != Some(own)
        || d.private_key != Some(clamped)
        || d.peers.len() != 2
    {
        return Err("device attributes");
    }
    let (p1, p2) = (&d.peers[0], &d.peers[1]);
    if p1.public_key != k1
        || p1.preshared_key != Some(psk)
        || p1.endpoint != Some(ep1)
        || p1.persistent_keepalive != Some(15)
        || p1.protocol_version != Some(1)
        || p1.last_handshake != Some((0, 0))
        || p1.allowed_ips
            != [
                AllowedIp::V4([10, 1, 0, 0], 16),
                AllowedIp::V6([0xfd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0], 64),
            ]
        || p2.public_key != k2
        || p2.preshared_key != Some([0; 32])
        || p2.endpoint != Some(ep2)
        || p2.allowed_ips != [AllowedIp::V4([10, 2, 0, 1], 32)]
    {
        return Err("peer attributes");
    }

    // An allowed IP moves to the peer that claims it last.
    if set(
        0,
        base().peer(PeerBuilder::new(&k2).allowed_ip(AllowedIp::V4([10, 1, 0, 0], 16), false)),
    ) != Some(0)
    {
        return Err("move allowed ip");
    }
    let (d, _) = show(0, name).map_err(|_| "show")?;
    if d.peers[0].allowed_ips.len() != 1 || d.peers[1].allowed_ips.len() != 2 {
        return Err("allowed ip did not move");
    }
    // WGALLOWEDIP_F_REMOVE_ME, WGPEER_F_REPLACE_ALLOWEDIPS.
    let req = base()
        .peer(PeerBuilder::new(&k2).allowed_ip(AllowedIp::V4([10, 1, 0, 0], 16), true))
        .peer(
            PeerBuilder::new(&k1)
                .flags(WGPEER_F_REPLACE_ALLOWEDIPS)
                .allowed_ip(AllowedIp::V4([10, 9, 9, 0], 24), false),
        );
    if set(0, req) != Some(0) {
        return Err("remove / replace allowed ips");
    }
    let (d, _) = show(0, name).map_err(|_| "show")?;
    if d.peers[0].allowed_ips != [AllowedIp::V4([10, 9, 9, 0], 24)]
        || d.peers[1].allowed_ips != [AllowedIp::V4([10, 2, 0, 1], 32)]
    {
        return Err("allowed ips after remove / replace");
    }
    // UPDATE_ONLY and REMOVE_ME on an unknown peer do nothing; REMOVE_ME
    // on a known one removes it; the device's own key is ignored.
    let req = base()
        .peer(PeerBuilder::new(&k3).flags(WGPEER_F_UPDATE_ONLY))
        .peer(PeerBuilder::new(&k3).flags(WGPEER_F_REMOVE_ME))
        .peer(PeerBuilder::new(&own))
        .peer(PeerBuilder::new(&k1).flags(WGPEER_F_REMOVE_ME));
    if set(0, req) != Some(0) {
        return Err("update-only / remove-me");
    }
    let (d, _) = show(0, name).map_err(|_| "show")?;
    if d.peers.len() != 1 || d.peers[0].public_key != k2 {
        return Err("peer set after update-only / remove-me");
    }
    // A new private key whose public key is a peer's removes that peer.
    if set(0, base().private_key(&[0x32; 32])) != Some(0) || dev.peer_by_key(&k2).is_some() {
        return Err("peer with the device's new public key kept");
    }

    // A dump split over many messages: a peer with 200 allowed IPs and a
    // few small peers, in 600-byte messages.
    let mut big = PeerBuilder::new(&k1);
    for i in 0..200u32 {
        big = big.allowed_ip(AllowedIp::V4([10, 100, (i >> 8) as u8, i as u8], 32), false);
    }
    let mut req = base().peer(big);
    for t in 0..5u8 {
        req = req.peer(PeerBuilder::new(&x25519_pub(&[0x50 + t; 32])));
    }
    if set(0, req) != Some(0) {
        return Err("big setconf");
    }
    crate::netlink_generic::__dump_test_knobs(Some(600), None);
    let shown = show(0, name);
    crate::netlink_generic::__dump_test_knobs(None, None);
    let (d, messages) = shown.map_err(|_| "split dump")?;
    if messages < 4
        || d.peers.len() != 6
        || d.peers[0].allowed_ips.len() != 200
        || d.peers[0].allowed_ips[199] != AllowedIp::V4([10, 100, 0, 199], 32)
        || d.listen_port != Some(40000)
    {
        return Err("split dump lost or repeated something");
    }
    Ok(())
}

fn smoke_wg_genl_set_get() -> TestResult {
    let name = "wgnl0";
    if ip_link_add(0, name) != Some(0) {
        return TestResult::Fail("ip link add");
    }
    // A second device of the same name is -EEXIST.
    let dup = ip_link_add(0, name);
    let r = if dup != Some(17) {
        Err("duplicate name")
    } else {
        netlink(name)
    };
    let _ = ip_link_del(0, name);
    if r.is_ok() && device::by_name_in(0, name).is_some() {
        return TestResult::Fail("ip link del");
    }
    r.map_or_else(TestResult::Fail, |()| TestResult::Pass)
}
kernel_test_in!("net/wireguard", smoke_wg_genl_set_get);
