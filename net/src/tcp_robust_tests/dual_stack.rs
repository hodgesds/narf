// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! AF_INET6 sockets that carry IPv4: which listener takes an IPv4 segment and
//! what its connection is called.

use super::*;
use crate::reuseport::{self, Group};
use crate::tcp::core::ConnectOptions;
use crate::tcp::listeners::{set_choice, Choice};

const PORT: u16 = 7_951;
const LOCAL: [u8; 4] = [10, 0, 146, 1];
const ANY6: [u8; 16] = [0; 16];

fn mapped(addr: [u8; 4]) -> [u8; 16] {
    core::net::Ipv4Addr::from(addr).to_ipv6_mapped().octets()
}

/// Run `test` on a fresh stack with one device at [`LOCAL`], given the peer.
fn on_fresh_stack(name: &'static str, test: fn([u8; 4]) -> Result<(), &'static str>) -> TestResult {
    let peer = reset(name, LOCAL);
    let result = test(peer);
    tcp_core::__reset_for_test();
    iface::unregister(name);
    let _ = drain();
    match result {
        Ok(()) => TestResult::Pass,
        Err(why) => TestResult::Fail(why),
    }
}

fn listen6(addr: [u8; 16], v6only: bool) -> Result<u32, &'static str> {
    tcp_core::listen_inet6_in(0, addr, PORT, 4, 0, v6only).map_err(|()| "listen failed")
}

/// Send a SYN from `peer`:`port`; the sequence number of the SYN-ACK, `None`
/// where a reset or nothing came back.
fn knock(peer: [u8; 4], port: u16) -> Option<u32> {
    let _ = drain();
    inject(syn(LOCAL, PORT, peer, port, 100));
    let frames = drain();
    let tcp = tcp_frames(&frames);
    let [answer] = tcp.as_slice() else {
        return None;
    };
    (frame_flags(answer) == FLAG_SYN | FLAG_ACK).then(|| frame_seq_ack(answer).0)
}

/// Complete the handshake that [`knock`] began.
fn answer(peer: [u8; 4], port: u16, iss: u32) {
    inject(Seg {
        flags: FLAG_ACK,
        ack: iss.wrapping_add(1),
        ..syn(LOCAL, PORT, peer, port, 101)
    });
}

/// Open a connection from `peer`:`port` and take it from `listener`.
fn open(listener: u32, peer: [u8; 4], port: u16) -> Result<u32, &'static str> {
    let iss = knock(peer, port).ok_or("a SYN was not answered with a SYN-ACK")?;
    answer(peer, port, iss);
    match tcp_core::accept(listener) {
        Ok(Some(id)) => Ok(id),
        _ => Err("the connection did not reach the listener"),
    }
}

/// A listener on `::` takes an IPv4 connection, which is an AF_INET6 socket
/// between v4-mapped addresses: `getsockname`, `/proc/net/tcp6` and
/// `sock_diag` show it as one, and `/proc/net/tcp` does not.
fn any_takes_ipv4(peer: [u8; 4]) -> Result<(), &'static str> {
    let listener = listen6(ANY6, false)?;
    let id = open(listener, peer, 46_000)?;
    let ends = (mapped(LOCAL), PORT, mapped(peer), 46_000);
    if tcp_core::endpoints6(id) != Some(ends) {
        return Err("the connection does not have v4-mapped addresses");
    }
    if __with_tcb(id, |t| (t.is_ipv6, t.v4_mapped)) != Some((false, true)) {
        return Err("the connection is not an AF_INET6 socket that carries IPv4");
    }
    let shown = tcp_core::snapshot6_in(0);
    let of = |id: u32| shown.iter().find(|t| t.id == id);
    if !of(id).is_some_and(|t| t.remote_addr == ends.2 && t.local_addr == ends.0) {
        return Err("the connection is not among the IPv6 ones");
    }
    if !of(listener).is_some_and(|t| t.local_addr == ANY6 && !t.v6only) {
        return Err("the listener is not among the IPv6 sockets");
    }
    if tcp_core::snapshot_in(0)
        .iter()
        .any(|t| t.id == id || t.id == listener)
    {
        return Err("an AF_INET6 socket is among the IPv4 ones");
    }
    Ok(())
}
fn smoke_tcp_listener_on_any6_takes_ipv4() -> TestResult {
    on_fresh_stack("tcp-dual-any", any_takes_ipv4)
}
kernel_test_in!("net/tcp/dual_stack", smoke_tcp_listener_on_any6_takes_ipv4);

/// With `IPV6_V6ONLY` a listener on `::` takes no IPv4 connection, nor does
/// one on an IPv6 address.
fn v6only_takes_no_ipv4(peer: [u8; 4]) -> Result<(), &'static str> {
    let v6only = listen6(ANY6, true)?;
    if knock(peer, 46_010).is_some() {
        return Err("a listener with IPV6_V6ONLY took an IPv4 connection");
    }
    tcp_core::remove_tcb(v6only);
    let mut loopback = ANY6;
    loopback[15] = 1;
    let _native = listen6(loopback, false)?;
    if knock(peer, 46_011).is_some() {
        return Err("a listener on ::1 took an IPv4 connection");
    }
    Ok(())
}
fn smoke_tcp_v6only_listener_takes_no_ipv4() -> TestResult {
    on_fresh_stack("tcp-dual-only", v6only_takes_no_ipv4)
}
kernel_test_in!(
    "net/tcp/dual_stack",
    smoke_tcp_v6only_listener_takes_no_ipv4
);

/// A listener on a v4-mapped address takes the connections to that address,
/// and none is left behind when it closes.
fn mapped_listener(peer: [u8; 4]) -> Result<(), &'static str> {
    let elsewhere = listen6(mapped([10, 0, 146, 77]), false)?;
    if knock(peer, 46_020).is_some() {
        return Err("a listener on another mapped address took the connection");
    }
    tcp_core::remove_tcb(elsewhere);
    let listener = listen6(mapped(LOCAL), false)?;
    let id = open(listener, peer, 46_021)?;
    if tcp_core::endpoints6(id).map(|ends| ends.0) != Some(mapped(LOCAL)) {
        return Err("the connection does not have the listener's address");
    }
    if tcp_core::endpoints6(listener) != Some((mapped(LOCAL), PORT, ANY6, 0)) {
        return Err("the listener does not have its mapped address");
    }
    tcp_core::remove_tcb(id);
    tcp_core::remove_tcb(listener);
    if knock(peer, 46_022).is_some() {
        return Err("a closed listener took a connection");
    }
    Ok(())
}
fn smoke_tcp_listener_on_mapped_address() -> TestResult {
    on_fresh_stack("tcp-dual-map", mapped_listener)
}
kernel_test_in!("net/tcp/dual_stack", smoke_tcp_listener_on_mapped_address);

/// `compute_score`: an IPv4 listener takes a connection before one on `::`,
/// also where it came later, and one on the address itself before both. When
/// the others are closed the one on `::` takes it.
fn ipv4_listener_before_any6(peer: [u8; 4]) -> Result<(), &'static str> {
    let dual = listen6(ANY6, false)?;
    let any = listen([0; 4], PORT, 4).map_err(|()| "listen failed")?;
    let id = open(any, peer, 46_030)?;
    if tcp_core::endpoints6(id).is_some() {
        return Err("a connection of an AF_INET listener is an AF_INET6 socket");
    }
    let exact = listen6(mapped(LOCAL), false)?;
    let _ = open(exact, peer, 46_031)?;
    tcp_core::remove_tcb(exact);
    tcp_core::remove_tcb(any);
    let _ = open(dual, peer, 46_032)?;
    Ok(())
}
fn smoke_tcp_ipv4_listener_before_any6() -> TestResult {
    on_fresh_stack("tcp-dual-score", ipv4_listener_before_any6)
}
kernel_test_in!("net/tcp/dual_stack", smoke_tcp_ipv4_listener_before_any6);

/// Of `SO_REUSEPORT` listeners on `0.0.0.0` and on `::`, those of one family
/// share the connections: the ones on `0.0.0.0` take all IPv4 ones, and the
/// ones on `::` share them once they are alone.
fn reuseport_groups_have_one_family(peer: [u8; 4]) -> Result<(), &'static str> {
    let duals = [listen6(ANY6, false)?, listen6(ANY6, false)?];
    let group = Group::of(u64::from(duals[0]), -1);
    group.add(u64::from(duals[1]), -1);
    for id in duals {
        let choice = Choice {
            place: reuseport::next_place(true),
            group: Some(group.clone()),
            key: u64::from(id),
            ..Default::default()
        };
        set_choice(id, choice);
    }
    let any = listen([0; 4], PORT, 8).map_err(|()| "listen failed")?;
    for port in 46_040..46_048 {
        let _ = open(any, peer, port)?;
    }
    tcp_core::remove_tcb(any);
    let mut taken = [0; 2];
    for port in 46_050..46_082 {
        let iss = knock(peer, port).ok_or("a SYN was not answered with a SYN-ACK")?;
        answer(peer, port, iss);
        for (count, listener) in taken.iter_mut().zip(duals) {
            *count += u32::from(matches!(tcp_core::accept(listener), Ok(Some(_))));
        }
    }
    if taken[0] + taken[1] != 32 || taken.contains(&0) {
        return Err("the listeners on :: did not share the IPv4 connections");
    }
    Ok(())
}
fn smoke_tcp_reuseport_groups_have_one_family() -> TestResult {
    on_fresh_stack("tcp-dual-group", reuseport_groups_have_one_family)
}
kernel_test_in!(
    "net/tcp/dual_stack",
    smoke_tcp_reuseport_groups_have_one_family
);

/// `cookie_v4_check` on a listener on `::`: a connection opened by a SYN
/// cookie is an AF_INET6 socket like any other.
fn cookie_connection(peer: [u8; 4]) -> Result<(), &'static str> {
    let listener = listen6(ANY6, false)?;
    let id = open(listener, peer, 46_090)?;
    let ends = (mapped(LOCAL), PORT, mapped(peer), 46_090);
    if tcp_core::endpoints6(id) != Some(ends) {
        return Err("a connection from a SYN cookie does not have v4-mapped addresses");
    }
    Ok(())
}
fn smoke_tcp_dual_stack_syn_cookie() -> TestResult {
    let syncookies = &narf_lib::sysctl::tcp::INITIAL.syncookies;
    let before = syncookies.get();
    syncookies.set(2);
    let result = on_fresh_stack("tcp-dual-cookie", cookie_connection);
    syncookies.set(before);
    result
}
kernel_test_in!("net/tcp/dual_stack", smoke_tcp_dual_stack_syn_cookie);

/// `tcp_v6_connect` to a v4-mapped address: IPv4 segments, v4-mapped names.
fn mapped_connect(peer: [u8; 4]) -> Result<(), &'static str> {
    let _ = drain();
    let options = ConnectOptions {
        inet6: true,
        ..Default::default()
    };
    let id = tcp_core::connect_start_in(0, peer, 80, options).map_err(|_| "connect failed")?;
    let frames = drain();
    let tcp = tcp_frames(&frames);
    let [sent] = tcp.as_slice() else {
        return Err("connect did not send one IPv4 SYN");
    };
    if frame_flags(sent) & (FLAG_SYN | FLAG_ACK) != FLAG_SYN {
        return Err("connect did not send a SYN");
    }
    let ends = tcp_core::endpoints6(id).map(|(local, _, remote, port)| (local, remote, port));
    if ends != Some((mapped(LOCAL), mapped(peer), 80)) {
        return Err("the connecting socket does not have v4-mapped addresses");
    }
    Ok(())
}
fn smoke_tcp_connect_to_mapped_peer() -> TestResult {
    on_fresh_stack("tcp-dual-conn", mapped_connect)
}
kernel_test_in!("net/tcp/dual_stack", smoke_tcp_connect_to_mapped_peer);
