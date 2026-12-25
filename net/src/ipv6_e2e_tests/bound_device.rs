// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! TCP over IPv6 bound to a device (`SO_BINDTODEVICE`, a link-local peer's
//! `sin6_scope_id`): what arrives and what leaves, over two devices.

use super::*;
use crate::ipv6::route::{self, NextHop};
use crate::pkt_tcp::{FLAG_ACK, FLAG_RST, FLAG_SYN};
use crate::tcp::core as tcp;
use narf_lib::errno;

const A: &str = "v6e2e-dev-a";
const B: &str = "v6e2e-dev-b";
const A_MAC: [u8; 6] = [0x02, 0, 0, 0, 0x7b, 0x0a];
const B_MAC: [u8; 6] = [0x02, 0, 0, 0, 0x7b, 0x0b];
const PEER_MAC: [u8; 6] = [0x02, 0, 0, 0, 0x7b, 0x99];
const GW_MAC: [u8; 6] = [0x02, 0, 0, 0, 0x7b, 0x01];

/// `2001:db8:0:7b::host`.
const fn global(host: u8) -> [u8; 16] {
    [
        0x20, 0x01, 0x0d, 0xb8, 0, 0x7b, 0, 0, 0, 0, 0, 0, 0, 0, 0, host,
    ]
}
/// `fe80::7b:host`.
const fn link_local(host: u8) -> [u8; 16] {
    [0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x7b, 0, host]
}
const PREFIX: [u8; 16] = global(0);
const LOCAL: [u8; 16] = global(1);
const PEER: [u8; 16] = global(2);

/// One TCP segment that left a device.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Sent {
    /// The device, by its address.
    from: [u8; 6],
    to: [u8; 6],
    src: [u8; 16],
    sport: u16,
    seq: u32,
    flags: u8,
}

fn sent() -> Vec<Sent> {
    const TCP: usize = ETH_HDR_LEN + IPV6_HDR_LEN;
    let word = |f: &[u8], at: usize| u32::from_be_bytes([f[at], f[at + 1], f[at + 2], f[at + 3]]);
    drain_v6()
        .iter()
        .filter(|f| f.len() >= TCP + 20 && f[ETH_HDR_LEN + 6] == NEXT_HEADER_TCP)
        .map(|f| {
            let mut s = Sent {
                from: [0; 6],
                to: [0; 6],
                src: [0; 16],
                sport: u16::from_be_bytes([f[TCP], f[TCP + 1]]),
                seq: word(f, TCP + 4),
                flags: f[TCP + 13],
            };
            s.to.copy_from_slice(&f[..6]);
            s.from.copy_from_slice(&f[6..12]);
            s.src.copy_from_slice(&f[ETH_HDR_LEN + 8..ETH_HDR_LEN + 24]);
            s
        })
        .collect()
}

/// Inject one segment on `dev`; what is sent for it.
fn exchange(
    dev: &str,
    (src, sport): ([u8; 16], u16),
    dst: [u8; 16],
    seq: u32,
    ack: u32,
    flags: u8,
) -> Vec<Sent> {
    ipv6_stack::rx_frame(dev, &tcp6_packet(src, dst, sport, seq, ack, flags));
    sent()
}

fn add_route(iface: &str, prefix_len: u8, gateway: Option<[u8; 16]>) {
    route::add(route::Route {
        prefix: if prefix_len == 0 { [0; 16] } else { PREFIX },
        prefix_len,
        gateway,
        iface: String::from(iface),
        metric: 0,
        valid_deadline_ns: 0,
        protocol: route::RTPROT_KERNEL,
        pref: route::PREF_MEDIUM,
    });
}

fn add_addr(iface: &str, addr: [u8; 16]) {
    addrs::add_in(
        0,
        addrs::Ipv6IfAddr {
            iface: String::from(iface),
            addr,
            prefix_len: 64,
            state: addrs::AddrState::Preferred,
            scope: addrs::scope_of(&addr),
            preferred_deadline_ns: u64::MAX,
            valid_deadline_ns: u64::MAX,
            temporary: false,
        },
    );
}

/// Run `test` with devices A and B, given their indexes. The best route to
/// [`PEER`] is out of B; A has a less specific one.
fn with_two_devices(test: fn(u32, u32) -> Result<(), &'static str>) -> TestResult {
    reset_v6(A, A_MAC);
    iface::register(B, B_MAC, v6_capture);
    tcp::__reset_for_test();
    add_route(A, 64, None);
    add_route(B, 96, None);
    for dev in [A, B] {
        seed_peer(dev, PEER, PEER_MAC);
    }
    let index = |dev| iface::ifindex_of(dev).unwrap_or(0);
    let result = match (index(A), index(B)) {
        (0, _) | (_, 0) => Err("setup: a device has no index"),
        (a, b) => test(a, b),
    };
    tcp::__reset_for_test();
    reset_v6(A, A_MAC);
    iface::unregister(B);
    iface::unregister(A);
    let _ = drain_v6();
    match result {
        Ok(()) => TestResult::Pass,
        Err(why) => TestResult::Fail(why),
    }
}

fn half_open(listener: u32) -> usize {
    tcp::__with_tcb(listener, |t| t.syn_queue_len).unwrap_or(usize::MAX)
}

/// Complete a handshake from `peer` on `dev`; the device the SYN-ACK left
/// by, and the accepted connection.
fn open(
    listener: u32,
    dev: &str,
    peer: ([u8; 16], u16),
    local: [u8; 16],
) -> Result<([u8; 6], u32), &'static str> {
    let answer = exchange(dev, peer, local, 100, 0, FLAG_SYN);
    let [syn_ack] = answer[..] else {
        return Err("a SYN was not answered once");
    };
    if syn_ack.flags != FLAG_SYN | FLAG_ACK {
        return Err("a SYN was not answered with a SYN-ACK");
    }
    let ack = syn_ack.seq.wrapping_add(1);
    if !exchange(dev, peer, local, 101, ack, FLAG_ACK).is_empty() {
        return Err("the last ACK of a handshake was answered");
    }
    match tcp::accept(listener) {
        Ok(Some(id)) => Ok((syn_ack.from, id)),
        _ => Err("a completed handshake reached no accept queue"),
    }
}

/// `inet6_csk_route_req`: the answer to a SYN goes by the routes of the
/// device the listener is bound to, also where another has a better one, and
/// without such a route there is no answer. Unbound, the best route is taken.
fn bound_listener_answers_by_its_device(a: u32, _b: u32) -> Result<(), &'static str> {
    let bound = tcp::listen6_on_in(0, LOCAL, TCP6_PORT, 4, a).map_err(|()| "listen failed")?;
    let (from, id) = open(bound, A, (PEER, 51_500), LOCAL)?;
    if from != A_MAC || tcp::bound_device(id) != a {
        return Err("a bound listener's connection does not leave by its device");
    }
    route::remove(&PREFIX, 64, A);
    if !exchange(A, (PEER, 51_501), LOCAL, 100, 0, FLAG_SYN).is_empty() || half_open(bound) != 0 {
        return Err("a SYN was taken without a route out of the listener's device");
    }
    tcp::remove_tcb(bound);

    let unbound = tcp::listen6_in(0, LOCAL, TCP6_PORT, 4).map_err(|()| "listen failed")?;
    let (from, id) = open(unbound, A, (PEER, 51_502), LOCAL)?;
    if from != B_MAC || tcp::bound_device(id) != 0 {
        return Err("an unbound listener's connection does not take the best route");
    }
    Ok(())
}
fn smoke_v6_bound_listener_answers_by_its_device() -> TestResult {
    with_two_devices(bound_listener_answers_by_its_device)
}
kernel_test_in!(
    "net/ipv6_e2e",
    smoke_v6_bound_listener_answers_by_its_device
);

/// `inet6_lhash2_lookup`: of two listeners on one address, one bound to the
/// device a SYN arrives on takes it, whichever came first.
fn bound_listener_before_unbound(a: u32, _b: u32) -> Result<(), &'static str> {
    let any = tcp::listen6_in(0, LOCAL, TCP6_PORT, 4).map_err(|()| "listen failed")?;
    let on_a = tcp::listen6_on_in(0, LOCAL, TCP6_PORT, 4, a).map_err(|()| "listen failed")?;
    let wildcard = tcp::listen6_on_in(0, [0; 16], TCP6_PORT, 4, a).map_err(|()| "listen failed")?;
    let _ = open(on_a, A, (PEER, 51_510), LOCAL)?;
    let _ = open(any, B, (PEER, 51_511), LOCAL)?;
    let _ = open(wildcard, A, (PEER, 51_512), global(3))?;
    Ok(())
}
fn smoke_v6_bound_listener_before_unbound() -> TestResult {
    with_two_devices(bound_listener_before_unbound)
}
kernel_test_in!("net/ipv6_e2e", smoke_v6_bound_listener_before_unbound);

/// `tcp_v6_connect`: a bound device's routes, a bound source address and a
/// bound port are kept.
fn active_open_keeps_what_is_bound(a: u32, _b: u32) -> Result<(), &'static str> {
    add_addr(A, global(0x0a));
    add_addr(B, global(0x0b));
    let _ = drain_v6();
    let start = |options| tcp::connect6_start_in(0, PEER, 443, options);
    let on_a = tcp::ConnectOptions {
        oif: a,
        ..Default::default()
    };

    let id = start(on_a).map_err(|_| "a connect on A was refused")?;
    let [syn] = sent()[..] else {
        return Err("a connect on A sent no SYN");
    };
    if (syn.from, syn.to, syn.src) != (A_MAC, PEER_MAC, global(0x0a)) {
        return Err("a SYN bound to A did not leave A from A's address");
    }
    if tcp::bound_device(id) != a {
        return Err("the connection is not bound to A");
    }
    tcp::remove_tcb(id);

    let named = tcp::ConnectOptions {
        local_addr6: Some(global(0x0a)),
        local_port: 40_123,
        ..Default::default()
    };
    let id = start(named).map_err(|_| "a connect from a bound address was refused")?;
    let [syn] = sent()[..] else {
        return Err("a connect from a bound address sent no SYN");
    };
    if (syn.from, syn.src, syn.sport) != (B_MAC, global(0x0a), 40_123) {
        return Err("a connect did not keep the bound address and port");
    }
    if start(named) != Err(errno::EADDRNOTAVAIL as i32) {
        return Err("a second connection took the same addresses and ports");
    }
    tcp::remove_tcb(id);

    route::remove(&PREFIX, 64, A);
    if start(on_a) != Err(errno::ENETUNREACH as i32) {
        return Err("a connect on A left without a route there");
    }
    add_route(A, 0, Some(link_local(1)));
    seed_peer(A, link_local(1), GW_MAC);
    let _ = start(on_a).map_err(|_| "a connect by A's default route was refused")?;
    match sent()[..] {
        [syn] if (syn.from, syn.to) == (A_MAC, GW_MAC) => Ok(()),
        _ => Err("a connect on A did not go to A's gateway"),
    }
}
fn smoke_v6_active_open_keeps_what_is_bound() -> TestResult {
    with_two_devices(active_open_keeps_what_is_bound)
}
kernel_test_in!("net/ipv6_e2e", smoke_v6_active_open_keeps_what_is_bound);

/// A link-local address means something on one device only: an unbound
/// listener answers there and binds the connection to it
/// (`tcp_v6_init_req`), so the same addresses and ports on two devices are
/// two connections, and a connect has to name the device.
fn link_local_peers_are_apart(a: u32, b: u32) -> Result<(), &'static str> {
    let peer = (link_local(2), 51_520);
    let local = link_local(1);
    for dev in [A, B] {
        seed_peer(dev, peer.0, PEER_MAC);
    }
    let listener = tcp::listen6_in(0, [0; 16], TCP6_PORT, 4).map_err(|()| "listen failed")?;
    let (from_a, on_a) = open(listener, A, peer, local)?;
    let (from_b, on_b) = open(listener, B, peer, local)?;
    if (from_a, from_b) != (A_MAC, B_MAC) {
        return Err("a link-local SYN was not answered where it arrived");
    }
    if (tcp::bound_device(on_a), tcp::bound_device(on_b)) != (a, b) {
        return Err("a link-local connection is not bound to its device");
    }
    tcp::remove_tcb(on_a);
    match exchange(A, peer, local, 101, 1, FLAG_ACK)[..] {
        [reset] if reset.flags == FLAG_RST && reset.from == A_MAC => {}
        _ => return Err("a segment of a closed connection was not reset where it arrived"),
    }
    let next = tcp::__with_tcb(on_b, |t| t.snd_nxt).ok_or("B's connection went with A's")?;
    if !exchange(B, peer, local, 101, next, FLAG_ACK).is_empty() {
        return Err("closing A's connection closed B's");
    }

    add_addr(A, local);
    let _ = drain_v6();
    let start = |oif| {
        let options = tcp::ConnectOptions {
            oif,
            ..Default::default()
        };
        tcp::connect6_start_in(0, peer.0, 443, options)
    };
    if start(0) != Err(errno::ENETUNREACH as i32) {
        return Err("a connect to a link-local peer needs no device");
    }
    let _ = start(a).map_err(|_| "a connect to a link-local peer on A was refused")?;
    match sent()[..] {
        [syn] if (syn.from, syn.src) == (A_MAC, local) => Ok(()),
        _ => Err("a link-local connect did not leave its device"),
    }
}
fn smoke_v6_link_local_peers_are_apart() -> TestResult {
    with_two_devices(link_local_peers_are_apart)
}
kernel_test_in!("net/ipv6_e2e", smoke_v6_link_local_peers_are_apart);

/// `sock_bindtoindex_locked` on a connection: it goes on over the device it
/// is bound to, once that knows the peer, and takes nothing from another.
fn connection_moves_to_a_device(a: u32, _b: u32) -> Result<(), &'static str> {
    const PEER_PORT: u16 = 51_530;
    ndp::neigh_remove(A, &PEER);
    let listener = tcp::listen6_in(0, LOCAL, TCP6_PORT, 4).map_err(|()| "listen failed")?;
    let (from, id) = open(listener, B, (PEER, PEER_PORT), LOCAL)?;
    tcp::remove_tcb(listener);
    if from != B_MAC {
        return Err("setup: the connection is not on B");
    }
    let mtu = iface::lookup(A).map_or(0, |dev| dev.mtu);
    let _ = tcp::__with_tcb_mut(id, |t| t.opts.peer_mss = 9_000);
    tcp::set_bound_device(id, a);
    if tcp::__with_tcb(id, |t| u32::from(t.opts.peer_mss)) != mtu.checked_sub(60) {
        return Err("the moved connection's segments do not fit the new device");
    }
    let asked = drain_v6().iter().any(|f| {
        f.len() > ETH_HDR_LEN + IPV6_HDR_LEN
            && f[6..12] == A_MAC
            && f[ETH_HDR_LEN + 6] == NEXT_HEADER_ICMPV6
            && f[ETH_HDR_LEN + IPV6_HDR_LEN] == ICMPV6_NEIGHBOR_SOLICITATION
    });
    if !asked {
        return Err("the peer was not asked for on the new device");
    }
    seed_peer(A, PEER, PEER_MAC);
    if tcp::send(id, b"moved") != Ok(5) {
        return Err("the moved connection takes no data");
    }
    let [data] = sent()[..] else {
        return Err("the moved connection sent nothing");
    };
    if (data.from, data.to) != (A_MAC, PEER_MAC) {
        return Err("the moved connection does not leave the new device");
    }
    let ack = data.seq.wrapping_add(5);
    match exchange(B, (PEER, PEER_PORT), LOCAL, 101, ack, FLAG_ACK)[..] {
        [reset] if reset.flags == FLAG_RST => {}
        _ => return Err("the moved connection takes segments from the old device"),
    }
    if !exchange(A, (PEER, PEER_PORT), LOCAL, 101, ack, FLAG_ACK).is_empty() {
        return Err("the moved connection refused a segment on the new device");
    }
    match tcp::__with_tcb(id, |t| t.snd_una) {
        Some(una) if una == ack => Ok(()),
        _ => Err("the acknowledgement on the new device was not used"),
    }
}
fn smoke_v6_connection_moves_to_a_device() -> TestResult {
    with_two_devices(connection_moves_to_a_device)
}
kernel_test_in!("net/ipv6_e2e", smoke_v6_connection_moves_to_a_device);

/// `rt6_score_route`: a bound socket has only its device's routes, an answer
/// no socket sends prefers a device among routes that are equally good.
fn routes_of_a_device(_a: u32, _b: u32) -> Result<(), &'static str> {
    let direct = |dev| NextHop::Direct(String::from(dev));
    let flow = route::Flow6::default();
    if route::lookup_in(0, &PEER, None) != direct(B)
        || route::lookup_on_in(0, &PEER, A, &flow) != direct(A)
        || route::lookup_on_in(0, &PEER, "v6e2e-none", &flow) != NextHop::Unreachable
    {
        return Err("a lookup on a device does not take that device's route");
    }
    if route::lookup_preferring_in(0, &PEER, A, &flow) != direct(B) {
        return Err("a preferred device came before a more specific route");
    }
    add_route(A, 96, None);
    if route::lookup_preferring_in(0, &PEER, A, &flow) != direct(A)
        || route::lookup_preferring_in(0, &PEER, B, &flow) != direct(B)
    {
        return Err("the preferred device was not taken among equal routes");
    }
    Ok(())
}
fn smoke_v6_routes_of_a_device() -> TestResult {
    with_two_devices(routes_of_a_device)
}
kernel_test_in!("net/ipv6_e2e", smoke_v6_routes_of_a_device);
