// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! AF_INET6 stream sockets and devices: `SO_BINDTODEVICE`, link-local
//! addresses and their `sin6_scope_id`, and what bind(2) and connect(2) keep.
//! One test is about AF_INET, which accepts as AF_INET6 does.

use super::*;
use alloc::string::String;
use alloc::vec::Vec;
use narf_net::ipv6::{addrs, ndp, route};

const NIC: &str = "abi-t6dev";
const NIC_MAC: [u8; 6] = [0x02, 0, 0, 0, 0x7c, 1];
const PEER_MAC: [u8; 6] = [0x02, 0, 0, 0, 0x7c, 2];
/// `fd00:0:0:7c::host`.
const fn ula(host: u8) -> [u8; 16] {
    [0xfd, 0, 0, 0, 0, 0, 0, 0x7c, 0, 0, 0, 0, 0, 0, 0, host]
}
/// `fe80::7c:host`.
const fn link_local(host: u8) -> [u8; 16] {
    [0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x7c, 0, host]
}
const NIC_ADDR: [u8; 16] = ula(1);
const NIC_LL: [u8; 16] = link_local(1);

static TX: narf_lib::sync::IrqSafeSpinLock<Vec<Vec<u8>>> =
    narf_lib::sync::IrqSafeSpinLock::new(Vec::new());

fn capture(frame: &[u8], _meta: narf_net::TxMeta) -> Result<(), ()> {
    TX.lock().push(frame.to_vec());
    Ok(())
}

/// `(source address, source port)` of each SYN the NIC sent since the last
/// call.
fn syns() -> Vec<([u8; 16], u16)> {
    let frames = core::mem::take(&mut *TX.lock());
    frames
        .iter()
        .filter(|f| f.len() >= 74 && f[12..14] == [0x86, 0xdd] && f[20] == 6)
        .filter(|f| f[67] & 0x12 == 0x02)
        .map(|f| {
            let mut src = [0; 16];
            src.copy_from_slice(&f[22..38]);
            (src, u16::from_be_bytes([f[54], f[55]]))
        })
        .collect()
}

/// Run `test` with the device [`NIC`], which has a global and a link-local
/// address, a route to its /64 and two known neighbours; it gets the index.
fn with_nic(test: fn(u32) -> Result<(), &'static str>) -> TestResult {
    with_setup(|| {
        narf_net::iface::register(NIC, NIC_MAC, capture);
        narf_net::iface::set_link_state(NIC, true);
        for addr in [NIC_ADDR, NIC_LL] {
            addrs::add_in(
                0,
                addrs::Ipv6IfAddr {
                    iface: String::from(NIC),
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
        route::add_in(
            0,
            route::Route {
                prefix: ula(0),
                prefix_len: 64,
                gateway: None,
                iface: String::from(NIC),
                metric: 256,
                valid_deadline_ns: 0,
                protocol: route::RTPROT_KERNEL,
                pref: route::PREF_MEDIUM,
            },
        );
        let peers = [ula(2), link_local(2)];
        for ip in peers {
            ndp::neigh_upsert_in(
                0,
                ndp::Neigh {
                    iface: String::from(NIC),
                    ip,
                    mac: Some(PEER_MAC),
                    state: ndp::NeighState::Reachable,
                    is_router: false,
                    deadline_ns: 0,
                },
            );
        }
        let _ = syns();
        let result = match narf_net::iface::ifindex_of(NIC) {
            Some(index) => test(index),
            None => Err("setup: the NIC has no index"),
        };
        for ip in peers {
            ndp::neigh_remove_in(0, NIC, &ip);
        }
        route::remove_in(0, &ula(0), 64, NIC);
        for addr in [NIC_ADDR, NIC_LL] {
            addrs::remove_in(0, NIC, &addr);
        }
        narf_net::iface::unregister(NIC);
        let _ = syns();
        result
    })
}

fn stream() -> Result<u64, &'static str> {
    sockopt_socket(so::AF_INET6, SOCK_STREAM | SOCK_NONBLOCK)
}

fn bind(fd: u64, ip: [u8; 16], port: u16, scope: u32) -> Option<i64> {
    let sa = sockaddr_in6(ip, port, scope);
    call(
        Syscall::SocketBind.raw(),
        a2(fd, sa.as_ptr() as u64, sa.len() as u64),
    )
}

fn connect(fd: u64, ip: [u8; 16], port: u16, scope: u32) -> Option<i64> {
    let sa = sockaddr_in6(ip, port, scope);
    call(
        Syscall::SocketConnect.raw(),
        a2(fd, sa.as_ptr() as u64, sa.len() as u64),
    )
}

/// `connect(AF_UNSPEC)`.
fn disconnect(fd: u64) -> Option<i64> {
    let unspec = [0u8; 28];
    call(
        Syscall::SocketConnect.raw(),
        a2(fd, unspec.as_ptr() as u64, unspec.len() as u64),
    )
}

fn listen(fd: u64) -> Result<(), &'static str> {
    match call(Syscall::SocketListen.raw(), a1(fd, 4)) {
        Some(0) => Ok(()),
        _ => Err("listen failed"),
    }
}

/// `(address, port, sin6_scope_id)` of the socket itself, or of its peer.
fn name(fd: u64, peer: bool) -> Result<([u8; 16], u16, u32), &'static str> {
    let mut out = [0u8; 28];
    let mut outlen = (out.len() as u32).to_ne_bytes();
    let nr = if peer {
        Syscall::SocketGetPeerName.raw()
    } else {
        Syscall::SocketGetSockName.raw()
    };
    if call(
        nr,
        a2(fd, out.as_mut_ptr() as u64, outlen.as_mut_ptr() as u64),
    ) != Some(0)
    {
        return Err("getsockname or getpeername failed");
    }
    let mut ip = [0; 16];
    ip.copy_from_slice(&out[8..24]);
    let port = u16::from_be_bytes([out[2], out[3]]);
    Ok((
        ip,
        port,
        u32::from_ne_bytes([out[24], out[25], out[26], out[27]]),
    ))
}

fn bind_to_device(fd: u64, device: &str) -> Result<(), &'static str> {
    match sockopt_set(fd, SOL_SOCKET, SO_BINDTODEVICE, device.as_bytes())? {
        0 => Ok(()),
        _ => Err("SO_BINDTODEVICE failed"),
    }
}

/// Two wildcard AF_INET6 listeners own one port on different devices, bound
/// to them before or after `bind`. A connection from this host reaches the
/// one of the device it arrives on, and is refused when that one is closed.
fn two_devices(_nic: u32) -> Result<(), &'static str> {
    const PORT: u16 = 34_129;
    let on_lo = stream()?;
    let on_nic = stream()?;
    // The first reservation is narrowed after bind; its sibling then fits.
    if bind(on_lo, [0; 16], PORT, 0) != Some(0) {
        return Err("bind failed");
    }
    bind_to_device(on_lo, "lo")?;
    bind_to_device(on_nic, NIC)?;
    if bind(on_nic, [0; 16], PORT, 0) != Some(0) {
        return Err("a listener on another device cannot share the port");
    }
    listen(on_lo)?;
    listen(on_nic)?;
    let duplicate = stream()?;
    if bind(duplicate, [0; 16], PORT, 0) != Some(EADDRINUSE) {
        return Err("a socket on no device shares the port");
    }
    // Which of the two accepts a connection to `ip`: (lo, NIC).
    let reached = |ip| -> Result<(bool, bool), &'static str> {
        let client = stream()?;
        let _ = connect(client, ip, PORT, 0);
        let mut got = [false; 2];
        for (fd, got) in [on_lo, on_nic].into_iter().zip(&mut got) {
            match call(Syscall::SocketAccept.raw(), a0(fd)) {
                Some(EAGAIN) => {}
                Some(conn) if conn >= 0 => {
                    sockopt_close(&[conn as u64]);
                    *got = true;
                }
                _ => return Err("accept failed"),
            }
        }
        sockopt_close(&[client]);
        Ok((got[0], got[1]))
    };
    if reached(IN6ADDR_LOOPBACK)? != (true, false) || reached([0; 16])? != (true, false) {
        return Err("a connection to ::1 did not reach the listener on lo alone");
    }
    if reached(NIC_ADDR)? != (false, true) {
        return Err("a connection to the NIC's address did not reach its listener alone");
    }
    // A bound client has only its device's routes, also to this host.
    let client = stream()?;
    bind_to_device(client, NIC)?;
    if connect(client, IN6ADDR_LOOPBACK, PORT, 0) != Some(ENETUNREACH) {
        return Err("a client on the NIC reached ::1");
    }
    if connect(client, NIC_ADDR, PORT, 0) != Some(0) {
        return Err("a client on the NIC did not reach its listener");
    }
    sockopt_close(&[client, on_nic]);
    let client = stream()?;
    if connect(client, NIC_ADDR, PORT, 0) != Some(ECONNREFUSED) {
        return Err("a connection nobody listens for is not refused");
    }
    sockopt_close(&[client, duplicate, on_lo]);
    Ok(())
}
fn smoke_abi_tcp6_listen_on_two_devices() -> TestResult {
    with_nic(two_devices)
}
kernel_test_in!(
    "syscall_abi/tcp-bind-listen",
    smoke_abi_tcp6_listen_on_two_devices
);

/// `sk_clone_lock`: an accepted AF_INET socket is on its listener's device.
fn smoke_abi_tcp_accepts_on_the_listeners_device() -> TestResult {
    with_setup(|| {
        const PORT: u16 = 34_136;
        let sa = sockaddr_in(0x7f00_0001, PORT);
        let (at, len) = (sa.as_ptr() as u64, sa.len() as u64);
        let listener = sockopt_socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK)?;
        let client = sockopt_socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK)?;
        bind_to_device(listener, "lo")?;
        if call(Syscall::SocketBind.raw(), a2(listener, at, len)) != Some(0) {
            return Err("bind failed");
        }
        listen(listener)?;
        if call(Syscall::SocketConnect.raw(), a2(client, at, len)) != Some(0) {
            return Err("connect failed");
        }
        let conn = call(Syscall::SocketAccept.raw(), a0(listener))
            .filter(|fd| *fd >= 0)
            .ok_or("accept failed")? as u64;
        let mut device = [0u8; 16];
        let got = sockopt_get(conn, SOL_SOCKET, SO_BINDTODEVICE, &mut device)?;
        sockopt_close(&[conn, client, listener]);
        if got != (0, 3) || device[..3] != *b"lo\0" {
            return Err("an accepted socket is not on its listener's device");
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/tcp-bind-listen",
    smoke_abi_tcp_accepts_on_the_listeners_device
);

/// `inet_bind_conflict`: sockets that set SO_REUSEADDR share a port, each with
/// a connection of its own, until one of them listens. `listen` looks for a
/// conflict again.
fn reuseaddr(_nic: u32) -> Result<(), &'static str> {
    const PORT: u16 = 34_131;
    let shared = || -> Result<u64, &'static str> {
        let fd = stream()?;
        match sockopt_set_int(fd, SOL_SOCKET, SO_REUSEADDR, 1)? {
            0 => Ok(fd),
            _ => Err("SO_REUSEADDR failed"),
        }
    };
    let (first, second) = (shared()?, shared()?);
    for (fd, port) in [(first, 80), (second, 81)] {
        if bind(fd, NIC_ADDR, PORT, 0) != Some(0) {
            return Err("sockets with SO_REUSEADDR cannot share a port");
        }
        if connect(fd, ula(2), port, 0) != Some(EINPROGRESS) || syns() != [(NIC_ADDR, PORT)] {
            return Err("a connection did not leave from the shared port");
        }
    }
    let plain = stream()?;
    if bind(plain, NIC_ADDR, PORT, 0) != Some(EADDRINUSE) {
        return Err("a socket without SO_REUSEADDR shares the port");
    }
    let (server, late) = (shared()?, shared()?);
    if bind(server, NIC_ADDR, PORT, 0) != Some(0) || bind(late, NIC_ADDR, PORT, 0) != Some(0) {
        return Err("a port in use by connections cannot be shared");
    }
    listen(server)?;
    let third = shared()?;
    if bind(third, NIC_ADDR, PORT, 0) != Some(EADDRINUSE) {
        return Err("the port of a listener can be bound");
    }
    if call(Syscall::SocketListen.raw(), a1(late, 4)) != Some(EADDRINUSE) {
        return Err("two sockets listen on one port");
    }
    sockopt_close(&[first, second, plain, server, late, third]);
    Ok(())
}
fn smoke_abi_tcp6_reuseaddr_shares_a_port() -> TestResult {
    with_nic(reuseaddr)
}
kernel_test_in!(
    "syscall_abi/tcp-bind-listen",
    smoke_abi_tcp6_reuseaddr_shares_a_port
);

/// `tcp_disconnect`: a socket without its connection is still bound to what
/// `bind` gave it, and only to that.
fn disconnect_keeps(_nic: u32) -> Result<(), &'static str> {
    const PORT: u16 = 34_132;
    let fd = stream()?;
    if bind(fd, NIC_ADDR, PORT, 0) != Some(0) || connect(fd, ula(2), 80, 0) != Some(EINPROGRESS) {
        return Err("a connect from a bound port did not start");
    }
    if disconnect(fd) != Some(0) || name(fd, false)? != (NIC_ADDR, PORT, 0) {
        return Err("a disconnect dropped the bound address and port");
    }
    let _ = syns();
    if connect(fd, ula(2), 81, 0) != Some(EINPROGRESS) || syns() != [(NIC_ADDR, PORT)] {
        return Err("the next connect did not leave from the bound address and port");
    }
    let free = stream()?;
    if connect(free, ula(2), 80, 0) != Some(EINPROGRESS)
        || disconnect(free) != Some(0)
        || name(free, false)? != ([0; 16], 0, 0)
    {
        return Err("a socket nobody bound is bound after a disconnect");
    }
    // The same over loopback.
    let server = stream()?;
    if bind(server, IN6ADDR_LOOPBACK, PORT + 1, 0) != Some(0) {
        return Err("bind failed");
    }
    listen(server)?;
    let bound = stream()?;
    if bind(bound, IN6ADDR_LOOPBACK, PORT + 2, 0) != Some(0) {
        return Err("bind failed");
    }
    for (client, want) in [
        (bound, (IN6ADDR_LOOPBACK, PORT + 2, 0)),
        (free, ([0; 16], 0, 0)),
    ] {
        if connect(client, IN6ADDR_LOOPBACK, PORT + 1, 0) != Some(0)
            || disconnect(client) != Some(0)
        {
            return Err("a loopback connection failed");
        }
        if name(client, false)? != want {
            return Err("a loopback disconnect did not keep what was bound");
        }
    }
    sockopt_close(&[fd, free, bound, server]);
    Ok(())
}
fn smoke_abi_tcp6_disconnect_keeps_what_is_bound() -> TestResult {
    with_nic(disconnect_keeps)
}
kernel_test_in!(
    "syscall_abi/tcp-bind-connect",
    smoke_abi_tcp6_disconnect_keeps_what_is_bound
);

/// `ipv6_chk_addr` for `bind`: an address on trial is not this host's yet, and
/// `::1` is on lo. `tcp_v6_connect`: a v4-mapped peer is an IPv4 one.
fn addresses(_nic: u32) -> Result<(), &'static str> {
    const PORT: u16 = 34_135;
    let trial = |state| addrs::Ipv6IfAddr {
        iface: String::from(NIC),
        addr: ula(3),
        prefix_len: 64,
        state,
        scope: addrs::scope_of(&ula(3)),
        preferred_deadline_ns: u64::MAX,
        valid_deadline_ns: u64::MAX,
        temporary: false,
    };
    let fd = stream()?;
    addrs::add_in(0, trial(addrs::AddrState::Tentative));
    let tentative = bind(fd, ula(3), PORT, 0);
    addrs::add_in(0, trial(addrs::AddrState::Preferred));
    let preferred = bind(fd, ula(3), PORT, 0);
    addrs::remove_in(0, NIC, &ula(3));
    if (tentative, preferred) != (Some(EADDRNOTAVAIL), Some(0)) {
        return Err("bind takes a tentative address, or not a preferred one");
    }
    let on_nic = stream()?;
    bind_to_device(on_nic, NIC)?;
    if bind(on_nic, IN6ADDR_LOOPBACK, PORT, 0) != Some(EADDRNOTAVAIL) {
        return Err("::1 can be bound on the NIC");
    }
    let mut mapped = [0; 16];
    mapped[10..].copy_from_slice(&[0xff, 0xff, 127, 0, 0, 1]);
    let v6only = stream()?;
    if sockopt_set_int(v6only, so::IPPROTO_IPV6, so::IPV6_V6ONLY, 1)? != 0 {
        return Err("IPV6_V6ONLY failed");
    }
    if connect(v6only, mapped, PORT, 0) != Some(ENETUNREACH) {
        return Err("an IPV6_V6ONLY socket connects to an IPv4 address");
    }
    mapped[12..].copy_from_slice(&[203, 0, 113, 7]);
    let fd2 = stream()?;
    if connect(fd2, mapped, PORT, 0) == Some(0) || !syns().is_empty() {
        return Err("an IPv6 SYN went to a v4-mapped address");
    }
    sockopt_close(&[fd, on_nic, v6only, fd2]);
    Ok(())
}
fn smoke_abi_tcp6_addresses_a_stream_takes() -> TestResult {
    with_nic(addresses)
}
kernel_test_in!(
    "syscall_abi/tcp-bind-connect",
    smoke_abi_tcp6_addresses_a_stream_takes
);

/// `tcp_v6_connect` and `inet6_hash_connect`: a connection keeps the address
/// and port its socket is bound to, and a bound device's routes.
fn connect_keeps(_nic: u32) -> Result<(), &'static str> {
    let named = stream()?;
    if bind(named, NIC_ADDR, 0, 0) != Some(0) {
        return Err("bind failed");
    }
    let (_, port, _) = name(named, false)?;
    if connect(named, ula(2), 80, 0) != Some(EINPROGRESS) {
        return Err("a connect from a bound address did not start");
    }
    if syns() != [(NIC_ADDR, port)] || name(named, false)? != (NIC_ADDR, port, 0) {
        return Err("connect dropped the bound source address or port");
    }
    let on_nic = stream()?;
    bind_to_device(on_nic, NIC)?;
    if connect(on_nic, ula(2), 80, 0) != Some(EINPROGRESS) {
        return Err("a connect on the NIC did not start");
    }
    match syns()[..] {
        [(NIC_ADDR, _)] => {}
        _ => return Err("a SYN on the NIC did not leave it"),
    }
    let on_lo = stream()?;
    bind_to_device(on_lo, "lo")?;
    if connect(on_lo, ula(2), 80, 0) != Some(ENETUNREACH) || !syns().is_empty() {
        return Err("a connect on lo left by another device");
    }
    sockopt_close(&[named, on_nic, on_lo]);
    Ok(())
}
fn smoke_abi_tcp6_connect_keeps_bound_address_port_and_device() -> TestResult {
    with_nic(connect_keeps)
}
kernel_test_in!(
    "syscall_abi/tcp-bind-connect",
    smoke_abi_tcp6_connect_keeps_bound_address_port_and_device
);

/// `__inet6_bind`, `tcp_v6_connect` and `inet6_getname`: a link-local
/// address needs a device, `sin6_scope_id` binds the socket to one, and names
/// report it. Other addresses have to be this host's.
fn scopes(nic: u32) -> Result<(), &'static str> {
    const PORT: u16 = 34_130;
    let fd = stream()?;
    for (ip, scope, want, what) in [
        (NIC_LL, 0, EINVAL, "a link-local bind needs no device"),
        (
            NIC_LL,
            so::NO_IFINDEX,
            ENODEV,
            "a bind to a device that is not there is not ENODEV",
        ),
        (
            link_local(9),
            nic,
            EADDRNOTAVAIL,
            "a link-local address the NIC lacks can be bound",
        ),
        (
            ula(9),
            0,
            EADDRNOTAVAIL,
            "an address this host lacks can be bound",
        ),
        (
            so::MDNS_V6,
            nic,
            EINVAL,
            "a stream binds a multicast address",
        ),
    ] {
        if bind(fd, ip, PORT, scope) != Some(want) {
            return Err(what);
        }
    }
    if bind(fd, NIC_LL, PORT, nic) != Some(0) || name(fd, false)? != (NIC_LL, PORT, nic) {
        return Err("a link-local bind does not report its device");
    }
    listen(fd)?;

    // From this host to its own link-local address.
    let client = stream()?;
    if connect(client, NIC_LL, PORT, 0) != Some(EINVAL) {
        return Err("a connect to a link-local address needs no device");
    }
    if connect(client, NIC_LL, PORT, nic) != Some(0) {
        return Err("a connect to a link-local listener failed");
    }
    let accepted = call(Syscall::SocketAccept.raw(), a0(fd))
        .filter(|fd| *fd >= 0)
        .ok_or("the link-local listener got no connection")? as u64;
    if name(client, true)? != (NIC_LL, PORT, nic) || name(accepted, false)? != (NIC_LL, PORT, nic) {
        return Err("a link-local connection does not report its device");
    }

    // To another host on the link.
    let out = stream()?;
    if connect(out, link_local(2), 80, nic) != Some(EINPROGRESS) {
        return Err("a connect to a link-local peer did not start");
    }
    match syns()[..] {
        [(NIC_LL, _)] => {}
        _ => return Err("a link-local SYN did not leave the NIC from its own address"),
    }
    if name(out, false)?.2 != nic {
        return Err("a link-local source does not report its device");
    }
    let elsewhere = stream()?;
    bind_to_device(elsewhere, "lo")?;
    if connect(elsewhere, link_local(2), 80, nic) != Some(EINVAL) {
        return Err("a scope other than the bound device was taken");
    }
    sockopt_close(&[elsewhere, out, accepted, client, fd]);
    Ok(())
}
fn smoke_abi_tcp6_link_local_scopes() -> TestResult {
    with_nic(scopes)
}
kernel_test_in!(
    "syscall_abi/tcp-bind-connect",
    smoke_abi_tcp6_link_local_scopes
);

/// The IPv6 headers of the segments that the NIC sent since the last call: traffic
/// class, hop limit and TCP flags.
fn headers6() -> Vec<(u8, u8, u8)> {
    let frames = core::mem::take(&mut *TX.lock());
    frames
        .iter()
        .filter(|f| f.len() >= 74 && f[12..14] == [0x86, 0xdd] && f[20] == 6)
        .map(|f| ((f[14] << 4) | (f[15] >> 4), f[21], f[67]))
        .collect()
}

/// A segment without data from port 80 of the peer arrives at `port` with the
/// traffic class `tos` and the hop limit `ttl`.
fn arrive6(port: u16, seq: u32, flags: u8, tos: u8, ttl: u8) {
    let mut header = narf_net::pkt_tcp::TcpHeader {
        src_port: 80,
        dst_port: port,
        sequence: seq,
        header_len: 20,
        flags,
        window: 65535,
        ..Default::default()
    };
    let sum = narf_net::pkt_ipv6::pseudo_checksum(ula(2), NIC_ADDR, 6, &header.encode());
    header.checksum = sum;
    let rx = narf_net::tcp::ip_fields::Arrived {
        ttl,
        tos,
        ..narf_net::tcp::ip_fields::Arrived::on(0)
    };
    narf_net::tcp::core::handle_segment6_from(0, ula(2), NIC_ADDR, &header.encode(), rx);
}

/// `ip6_xmit`, `tcp_v6_send_synack`, `tcp_v6_send_response`, `ip6_min_hopcount`:
/// IPV6_TCLASS and IPV6_UNICAST_HOPS are in the segments of a connection and in the
/// SYN-ACK of a listener. A reset has the traffic class of the segment, without the
/// ECN bits. With IPV6_MINHOPCOUNT what comes from farther away is dropped.
fn header_fields(_nic: u32) -> Result<(), &'static str> {
    const PORT: u16 = 34_140;
    const IPV6_MINHOPCOUNT: u64 = 73;
    const SYN: u8 = 2;
    const RST: u8 = 4;
    const ACK: u8 = 16;
    let set = |fd: u64, name: u64, value: i32| -> Result<(), &'static str> {
        match sockopt_set_int(fd, so::IPPROTO_IPV6, name, value)? {
            0 => Ok(()),
            _ => Err("an option of IPPROTO_IPV6 was refused"),
        }
    };
    let client = stream()?;
    set(client, so::IPV6_UNICAST_HOPS, 42)?;
    set(client, so::IPV6_TCLASS, 0xbb)?;
    let _ = headers6();
    if connect(client, ula(2), 80, 0) != Some(EINPROGRESS) || headers6() != [(0xb8, 42, SYN)] {
        return Err("a SYN does not have IPV6_TCLASS and IPV6_UNICAST_HOPS");
    }
    let server = stream()?;
    set(server, so::IPV6_UNICAST_HOPS, 43)?;
    set(server, so::IPV6_TCLASS, 0x28)?;
    set(server, IPV6_MINHOPCOUNT, 200)?;
    if bind(server, NIC_ADDR, PORT, 0) != Some(0) {
        return Err("bind failed");
    }
    listen(server)?;
    arrive6(PORT, 100, SYN, 0x13, 199);
    if !headers6().is_empty() {
        return Err("a listener with IPV6_MINHOPCOUNT answered a SYN from afar");
    }
    arrive6(PORT, 100, SYN, 0x13, 200);
    if headers6() != [(0x28, 43, SYN | ACK)] {
        return Err("a SYN-ACK does not have the header of its listener");
    }
    arrive6(PORT, 101, RST, 0, 255);
    arrive6(PORT + 1, 100, SYN, 0x13, 64);
    if headers6() != [(0x10, 64, RST | ACK)] {
        return Err("a reset does not have the traffic class of the segment");
    }
    sockopt_close(&[client, server]);
    Ok(())
}
fn smoke_abi_tcp6_segments_have_the_sockets_header() -> TestResult {
    with_nic(header_fields)
}
kernel_test_in!(
    "syscall_abi/tcp-header",
    smoke_abi_tcp6_segments_have_the_sockets_header
);
