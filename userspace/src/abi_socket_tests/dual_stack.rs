// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Related Linux source: net/ipv6/af_inet6.c (inet6_create, __inet6_bind),
// net/ipv4/inet_connection_sock.c (inet_rcv_saddr_equal), net/ipv6/tcp_ipv6.c
// (tcp_v6_connect, tcp_v6_mapped_child).
// Linux kernel credits: see LICENSES.md.

//! AF_INET6 sockets that serve IPv4 as well: the ports they share with AF_INET
//! ones, `IPV6_V6ONLY`, and the IPv4 connections they open and accept.

use super::*;
use crate::abi_proc2_tests::read_proc_file;
use alloc::vec::Vec;

const ANY6: [u8; 16] = [0; 16];
const LOOP6: [u8; 16] = IN6ADDR_LOOPBACK;
const LOOP4: [u8; 4] = [127, 0, 0, 1];
const OTHER4: [u8; 4] = [127, 0, 0, 2];
const KINDS: [u64; 2] = [SOCK_STREAM, SOCK_DGRAM];

/// `::ffff:a.b.c.d`.
const fn mapped([a, b, c, d]: [u8; 4]) -> [u8; 16] {
    [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, a, b, c, d]
}

/// The address that a socket of one family is bound to.
#[derive(Clone, Copy)]
enum At {
    Inet([u8; 4]),
    Inet6([u8; 16]),
    /// With `IPV6_V6ONLY`.
    Only6([u8; 16]),
}

/// A socket of the family of `at`, not bound yet.
fn socket_for(at: At, kind: u64) -> Result<u64, &'static str> {
    let domain = match at {
        At::Inet(_) => AF_INET,
        At::Inet6(_) | At::Only6(_) => AF_INET6,
    };
    let fd = sockopt_socket(domain, kind | SOCK_NONBLOCK)?;
    if matches!(at, At::Only6(_)) && set_v6only(fd, 1)? != 0 {
        return Err("IPV6_V6ONLY failed");
    }
    Ok(fd)
}

fn bind_at(fd: u64, at: At, port: u16) -> Option<i64> {
    let bind = |sa: &[u8]| {
        call(
            Syscall::SocketBind.raw(),
            a2(fd, sa.as_ptr() as u64, sa.len() as u64),
        )
    };
    match at {
        At::Inet(ip) => bind(&sockaddr_in(u32::from_be_bytes(ip), port)),
        At::Inet6(ip) | At::Only6(ip) => bind(&sockaddr_in6(ip, port, 0)),
    }
}

/// A socket bound to `at` and `port`.
fn bound(at: At, kind: u64, port: u16) -> Result<u64, &'static str> {
    let fd = socket_for(at, kind)?;
    match bind_at(fd, at, port) {
        Some(0) => Ok(fd),
        _ => Err("bind failed"),
    }
}

fn set_v6only(fd: u64, on: i32) -> Result<i64, &'static str> {
    sockopt_set_int(fd, so::IPPROTO_IPV6, so::IPV6_V6ONLY, on)
}

fn v6only(fd: u64) -> Result<i32, &'static str> {
    sockopt_get_int(fd, so::IPPROTO_IPV6, so::IPV6_V6ONLY)
}

/// `inet_rcv_saddr_equal`: two sockets share a port where no packet could come
/// to both, whatever their families, and whichever of them comes first.
fn smoke_abi_dual_stack_binds_share_one_port_space() -> TestResult {
    const PORT: u16 = 46_201;
    let any4 = At::Inet([0; 4]);
    let cases = [
        (At::Inet6(ANY6), any4, true),
        (At::Inet6(ANY6), At::Inet(LOOP4), true),
        (At::Inet6(ANY6), At::Inet6(mapped(LOOP4)), true),
        (At::Inet6(ANY6), At::Inet6(LOOP6), true),
        (At::Only6(ANY6), any4, false),
        (At::Only6(ANY6), At::Inet(LOOP4), false),
        (At::Only6(ANY6), At::Inet6(mapped(LOOP4)), false),
        (At::Only6(ANY6), At::Inet6(ANY6), true),
        (At::Inet6(mapped(LOOP4)), At::Inet(LOOP4), true),
        (At::Inet6(mapped(LOOP4)), any4, true),
        (At::Inet6(mapped([0; 4])), At::Inet(LOOP4), true),
        (At::Inet6(mapped(LOOP4)), At::Inet(OTHER4), false),
        (At::Inet6(LOOP6), any4, false),
        (At::Inet6(LOOP6), At::Inet6(mapped([0; 4])), false),
    ];
    with_setup(|| {
        for kind in KINDS {
            for (one, two, conflict) in cases {
                for (first, second) in [(one, two), (two, one)] {
                    let holder = bound(first, kind, PORT)?;
                    let late = socket_for(second, kind)?;
                    let got = bind_at(late, second, PORT);
                    sockopt_close(&[late, holder]);
                    match (conflict, got) {
                        (true, Some(EADDRINUSE)) | (false, Some(0)) => {}
                        (true, _) => return Err("two sockets share a port and an address"),
                        (false, _) => return Err("a bind kept another address off its port"),
                    }
                }
            }
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/dual-stack",
    smoke_abi_dual_stack_binds_share_one_port_space
);

/// Sockets of two families share a port as those of one do: with SO_REUSEADDR
/// on both, also where one got it after its bind, or on different devices.
fn smoke_abi_dual_stack_port_is_shared_by_option() -> TestResult {
    const PORT: u16 = 46_202;
    with_setup(|| {
        let any4 = At::Inet([0; 4]);
        for kind in KINDS {
            let first = bound(At::Inet6(ANY6), kind, PORT)?;
            let second = socket_for(any4, kind)?;
            if sockopt_set_int(second, SOL_SOCKET, SO_REUSEADDR, 1)? != 0
                || bind_at(second, any4, PORT) != Some(EADDRINUSE)
            {
                return Err("SO_REUSEADDR on one socket alone shares the port");
            }
            if sockopt_set_int(first, SOL_SOCKET, SO_REUSEADDR, 1)? != 0
                || bind_at(second, any4, PORT) != Some(0)
            {
                return Err("SO_REUSEADDR on both sockets does not share the port");
            }
            sockopt_close(&[first, second]);

            let (first, second) = (socket_for(At::Inet6(ANY6), kind)?, socket_for(any4, kind)?);
            for (fd, index) in [(first, 1), (second, so::NO_IFINDEX as i32)] {
                if sockopt_set_int(fd, SOL_SOCKET, so::SO_BINDTOIFINDEX, index)? != 0 {
                    return Err("SO_BINDTOIFINDEX failed");
                }
            }
            if bind_at(first, At::Inet6(ANY6), PORT) != Some(0)
                || bind_at(second, any4, PORT) != Some(0)
            {
                return Err("sockets on different devices do not share the port");
            }
            sockopt_close(&[first, second]);
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/dual-stack",
    smoke_abi_dual_stack_port_is_shared_by_option
);

/// `sk_uid`: SO_REUSEPORT shares a port between the families, and with one user
/// only.
fn smoke_abi_dual_stack_reuseport_is_for_one_user() -> TestResult {
    const PORT: u16 = 46_206;
    let any4 = At::Inet([0; 4]);
    let any6 = At::Inet6(ANY6);
    let reusing = |at: At, kind: u64| -> Result<Option<i64>, &'static str> {
        let fd = socket_for(at, kind)?;
        if sockopt_set_int(fd, SOL_SOCKET, so::SO_REUSEPORT, 1)? != 0 {
            return Err("SO_REUSEPORT failed");
        }
        Ok(bind_at(fd, at, PORT))
    };
    with_setup(|| {
        for kind in KINDS {
            for at in [any6, any4, At::Inet6(mapped(LOOP4))] {
                if reusing(at, kind)? != Some(0) {
                    return Err("SO_REUSEPORT does not share the port of one user");
                }
            }
        }
        drop_to_unprivileged_uid()?;
        for kind in KINDS {
            for at in [any6, any4, At::Inet6(mapped(LOOP4))] {
                if reusing(at, kind)? != Some(EADDRINUSE) {
                    return Err("SO_REUSEPORT shares a port with another user");
                }
            }
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/dual-stack",
    smoke_abi_dual_stack_reuseport_is_for_one_user
);

/// `__inet6_bind`: a socket bound to one IPv6 address is an IPv6-only one, and
/// says so. One on `::` or on a v4-mapped address keeps what it had, as does
/// one whose bind fails.
fn smoke_abi_dual_stack_bind_sets_v6only() -> TestResult {
    const PORT: u16 = 46_203;
    with_setup(|| {
        for kind in KINDS {
            for (ip, only) in [(ANY6, 0), (mapped(LOOP4), 0), (LOOP6, 1)] {
                let fd = bound(At::Inet6(ip), kind, PORT)?;
                let got = v6only(fd)?;
                let late = set_v6only(fd, 1 - only)?;
                sockopt_close(&[fd]);
                if got != only {
                    return Err("IPV6_V6ONLY is not what the bound address makes it");
                }
                if late != EINVAL {
                    return Err("IPV6_V6ONLY of a bound socket is not EINVAL");
                }
            }
            let holder = bound(At::Inet6(LOOP6), kind, PORT)?;
            let late = socket_for(At::Inet6(LOOP6), kind)?;
            let got = (bind_at(late, At::Inet6(LOOP6), PORT), v6only(late)?);
            sockopt_close(&[holder, late]);
            if got != (Some(EADDRINUSE), 0) {
                return Err("a bind that failed changed IPV6_V6ONLY");
            }
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/dual-stack",
    smoke_abi_dual_stack_bind_sets_v6only
);

const BINDV6ONLY: &[u8] = b"/proc/sys/net/ipv6/bindv6only\0";

fn write_bindv6only(value: &str) -> Result<(), &'static str> {
    let fd = call_open(BINDV6ONLY.as_ptr() as u64, 1)
        .filter(|fd| *fd >= 0)
        .ok_or("cannot open bindv6only")? as u64;
    let args = a2(fd, value.as_ptr() as u64, value.len() as u64);
    let written = call(Syscall::Write.raw(), args);
    sockopt_close(&[fd]);
    match written {
        Some(n) if n > 0 => Ok(()),
        _ => Err("cannot write bindv6only"),
    }
}

/// `inet6_create`: `net.ipv6.bindv6only` is what IPV6_V6ONLY of a new socket
/// is, and the socket can change it.
fn smoke_abi_dual_stack_bindv6only_sysctl() -> TestResult {
    const PORT: u16 = 46_204;
    with_setup(|| {
        let mut before = [0u8; 8];
        if read_proc_file(BINDV6ONLY, &mut before)? == 0 || before[0] != b'0' {
            return Err("bindv6only is not 0 by default");
        }
        write_bindv6only("1")?;
        let sockets = KINDS.map(|kind| sockopt_socket(AF_INET6, kind));
        write_bindv6only("0")?;
        for (socket, kind) in sockets.into_iter().zip(KINDS) {
            let socket = socket?;
            if v6only(socket)? != 1 {
                return Err("a new socket does not have IPV6_V6ONLY from bindv6only");
            }
            let any4 = bound(At::Inet([0; 4]), kind, PORT)?;
            if bind_at(socket, At::Inet6(ANY6), PORT) != Some(0) {
                return Err("bindv6only did not keep the socket off IPv4");
            }
            let later = sockopt_socket(AF_INET6, kind)?;
            if v6only(later)? != 0 {
                return Err("bindv6only of 0 did not come back");
            }
            sockopt_close(&[any4, socket, later]);
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/dual-stack",
    smoke_abi_dual_stack_bindv6only_sysctl
);

fn connect_to(fd: u64, sa: &[u8]) -> Option<i64> {
    call(
        Syscall::SocketConnect.raw(),
        a2(fd, sa.as_ptr() as u64, sa.len() as u64),
    )
}

/// `udp_v4_rehash`: a UDP socket on any address holds its port at the address
/// that connect() gives it, for as long as it is connected. One on `::` with an
/// IPv6 peer still keeps AF_INET sockets off `0.0.0.0` (`LOOPBACK4_IPV6`).
fn smoke_abi_dual_stack_connected_udp_holds_one_address() -> TestResult {
    const PORT: u16 = 46_205;
    with_setup(|| {
        let unspec = [0u8; 28];
        let to4 = sockaddr_in(u32::from_be_bytes(LOOP4), 9);
        let to6 = sockaddr_in6(mapped(LOOP4), 9, 0);
        for (any, peer) in [(At::Inet([0; 4]), &to4[..]), (At::Inet6(ANY6), &to6[..])] {
            let socket = bound(any, SOCK_DGRAM, PORT)?;
            if connect_to(socket, peer) != Some(0) {
                return Err("connect failed");
            }
            let other = socket_for(At::Inet(OTHER4), SOCK_DGRAM)?;
            let same = socket_for(At::Inet(LOOP4), SOCK_DGRAM)?;
            let while_connected = (
                bind_at(same, At::Inet(LOOP4), PORT),
                bind_at(other, At::Inet(OTHER4), PORT),
            );
            sockopt_close(&[other]);
            if connect_to(socket, &unspec) != Some(0) {
                return Err("connect(AF_UNSPEC) failed");
            }
            let late = socket_for(At::Inet(OTHER4), SOCK_DGRAM)?;
            let after = bind_at(late, At::Inet(OTHER4), PORT);
            sockopt_close(&[socket, same, late]);
            if while_connected != (Some(EADDRINUSE), Some(0)) {
                return Err("a connected socket does not hold its port at one address");
            }
            if after != Some(EADDRINUSE) {
                return Err("a disconnected socket does not hold its port at every address");
            }
        }
        let socket = bound(At::Inet6(ANY6), SOCK_DGRAM, PORT)?;
        if connect_to(socket, &sockaddr_in6(LOOP6, 9, 0)) != Some(0) {
            return Err("connect to an IPv6 peer failed");
        }
        for (at, expected) in [(At::Inet([0; 4]), EADDRINUSE), (At::Inet(LOOP4), 0)] {
            let late = socket_for(at, SOCK_DGRAM)?;
            let got = bind_at(late, at, PORT);
            sockopt_close(&[late]);
            if got != Some(expected) {
                return Err("a socket with an IPv6 peer does not hold its port on 0.0.0.0 alone");
            }
        }
        sockopt_close(&[socket]);
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/dual-stack",
    smoke_abi_dual_stack_connected_udp_holds_one_address
);

/// A socket's name: the family, a v4-mapped address for an IPv4 one, and the
/// port.
type Name = (u64, [u8; 16], u16);

fn name_of(sa: &[u8; 28]) -> Name {
    let family = u64::from(u16::from_ne_bytes([sa[0], sa[1]]));
    let mut ip = [0; 16];
    if family == AF_INET6 {
        ip.copy_from_slice(&sa[8..24]);
    } else {
        ip = mapped([sa[4], sa[5], sa[6], sa[7]]);
    }
    (family, ip, u16::from_be_bytes([sa[2], sa[3]]))
}

/// getsockname, or getpeername with `peer`.
fn name(fd: u64, peer: bool) -> Result<Name, &'static str> {
    let nr = if peer {
        Syscall::SocketGetPeerName.raw()
    } else {
        Syscall::SocketGetSockName.raw()
    };
    let (mut sa, mut len) = ([0u8; 28], 28u32);
    let args = a2(fd, sa.as_mut_ptr() as u64, (&mut len as *mut u32) as u64);
    match call(nr, args) {
        Some(0) => Ok(name_of(&sa)),
        _ => Err("getsockname or getpeername failed"),
    }
}

/// accept(2), with the address that it gives.
fn accept(listener: u64) -> Result<(u64, Name), &'static str> {
    let (mut sa, mut len) = ([0u8; 28], 28u32);
    let args = a2(
        listener,
        sa.as_mut_ptr() as u64,
        (&mut len as *mut u32) as u64,
    );
    match call(Syscall::SocketAccept.raw(), args) {
        Some(fd) if fd >= 0 => Ok((fd as u64, name_of(&sa))),
        _ => Err("accept failed"),
    }
}

fn listening(at: At, port: u16) -> Result<u64, &'static str> {
    let fd = bound(at, SOCK_STREAM, port)?;
    match call(Syscall::SocketListen.raw(), a1(fd, 8)) {
        Some(0) => Ok(fd),
        _ => Err("listen failed"),
    }
}

/// connect(2) to `at`, with a sockaddr of the socket's own family.
fn connect_at(fd: u64, at: At, port: u16) -> Option<i64> {
    match at {
        At::Inet(ip) => connect_to(fd, &sockaddr_in(u32::from_be_bytes(ip), port)),
        At::Inet6(ip) | At::Only6(ip) => connect_to(fd, &sockaddr_in6(ip, port, 0)),
    }
}

/// `tcp_v6_mapped_child`, `ipv6_mapped`: IPv4 connections reach a listener on
/// `::` and one on a v4-mapped address, from a socket of either family, and one
/// on an IPv4 address takes those of AF_INET6 sockets. Each end has the
/// addresses in its own family, v4-mapped in AF_INET6.
fn smoke_abi_dual_stack_tcp_within_the_host() -> TestResult {
    const PORT: u16 = 46_210;
    let any4 = At::Inet([0; 4]);
    with_setup(|| {
        for (server, client, family, peer_family) in [
            (At::Inet6(ANY6), At::Inet(LOOP4), AF_INET6, AF_INET),
            (
                At::Inet6(ANY6),
                At::Inet6(mapped(LOOP4)),
                AF_INET6,
                AF_INET6,
            ),
            (At::Inet6(mapped(LOOP4)), At::Inet(LOOP4), AF_INET6, AF_INET),
            (
                At::Inet6(mapped([0; 4])),
                At::Inet(LOOP4),
                AF_INET6,
                AF_INET,
            ),
            (any4, At::Inet6(mapped(LOOP4)), AF_INET, AF_INET6),
            // `ip_route_connect`: 0.0.0.0 is this host.
            (
                At::Inet(LOOP4),
                At::Inet6(mapped([0; 4])),
                AF_INET,
                AF_INET6,
            ),
        ] {
            let listener = listening(server, PORT)?;
            let fd = socket_for(client, SOCK_STREAM)?;
            if connect_at(fd, client, PORT) != Some(0) {
                return Err("an IPv4 connection did not reach the listener");
            }
            let (conn, from) = accept(listener)?;
            let ip = mapped(LOOP4);
            let own = name(fd, false)?;
            if own.0 != peer_family || own.1 != ip || name(fd, true)? != (peer_family, ip, PORT) {
                return Err("the connecting socket's names are not of its family");
            }
            let wanted = (family, ip, own.2);
            if from != wanted || name(conn, true)? != wanted {
                return Err("the accepted socket's peer is not of its family");
            }
            if name(conn, false)? != (family, ip, PORT) {
                return Err("the accepted socket's own name is not of its family");
            }
            let mut buf = [0u8; 8];
            for (tx, rx, text) in [(fd, conn, b"ping"), (conn, fd, b"pong")] {
                let sent = call(
                    Syscall::SocketSend.raw(),
                    a3(tx, text.as_ptr() as u64, text.len() as u64, 0),
                );
                if sent != Some(4) || sockopt_recv_nb(rx, &mut buf) != Some(4) || buf[..4] != *text
                {
                    return Err("the connection does not carry data");
                }
            }
            sockopt_close(&[fd, conn, listener]);
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/dual-stack",
    smoke_abi_dual_stack_tcp_within_the_host
);

/// `tcp_v6_connect`: an IPv6-only socket, which one bound to an IPv6 address
/// is, reaches no IPv4 address, and one bound to an IPv4 address no IPv6 one.
/// For the latter `::` is 127.0.0.1. An IPv6-only listener on `::` takes no
/// IPv4 connection, and an AF_INET listener none to `::1`.
fn smoke_abi_dual_stack_tcp_keeps_families_apart() -> TestResult {
    const PORT: u16 = 46_211;
    with_setup(|| {
        let to4 = At::Inet6(mapped(LOOP4));
        let to6 = At::Inet6(LOOP6);
        let only = listening(At::Only6(ANY6), PORT)?;
        let v4 = socket_for(At::Inet(LOOP4), SOCK_STREAM)?;
        if connect_at(v4, At::Inet(LOOP4), PORT) != Some(ECONNREFUSED) {
            return Err("an IPv6-only listener took an IPv4 connection");
        }
        let v4_listener = listening(At::Inet([0; 4]), PORT)?;
        for (socket, to, expected) in [
            (socket_for(At::Only6(ANY6), SOCK_STREAM)?, to4, ENETUNREACH),
            (
                bound(At::Inet6(LOOP6), SOCK_STREAM, PORT + 1)?,
                to4,
                ENETUNREACH,
            ),
            (bound(to4, SOCK_STREAM, PORT + 1)?, to6, EAFNOSUPPORT),
        ] {
            let got = connect_at(socket, to, PORT);
            sockopt_close(&[socket]);
            if got != Some(expected) {
                return Err("a socket of one family reaches an address of the other");
            }
        }
        sockopt_close(&[only]);
        let client = socket_for(to6, SOCK_STREAM)?;
        if connect_at(client, to6, PORT) != Some(ECONNREFUSED) {
            return Err("an AF_INET listener took an IPv6 connection");
        }
        let client = bound(to4, SOCK_STREAM, PORT + 1)?;
        if connect_at(client, At::Inet6(ANY6), PORT) != Some(0)
            || accept(v4_listener)?.1 != (AF_INET, mapped(LOOP4), PORT + 1)
        {
            return Err(":: is not 127.0.0.1 for a socket bound to an IPv4 address");
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/dual-stack",
    smoke_abi_dual_stack_tcp_keeps_families_apart
);

/// `compute_score`: with listeners of both families on one port
/// (SO_REUSEPORT) the AF_INET one takes the IPv4 connections, and the one on
/// `::` those to IPv6 addresses.
fn smoke_abi_dual_stack_tcp_prefers_an_inet_listener() -> TestResult {
    const PORT: u16 = 46_212;
    with_setup(|| {
        let mut listeners = [0u64; 2];
        for (slot, at) in listeners
            .iter_mut()
            .zip([At::Inet6(ANY6), At::Inet([0; 4])])
        {
            *slot = socket_for(at, SOCK_STREAM)?;
            if sockopt_set_int(*slot, SOL_SOCKET, so::SO_REUSEPORT, 1)? != 0
                || bind_at(*slot, at, PORT) != Some(0)
                || call(Syscall::SocketListen.raw(), a1(*slot, 8)) != Some(0)
            {
                return Err("SO_REUSEPORT does not share a port between families");
            }
        }
        let [dual, inet] = listeners;
        for (to, listener) in [
            (At::Inet(LOOP4), inet),
            (At::Inet6(mapped(LOOP4)), inet),
            (At::Inet6(LOOP6), dual),
        ] {
            let client = socket_for(to, SOCK_STREAM)?;
            if connect_at(client, to, PORT) != Some(0) {
                return Err("connect failed");
            }
            let (conn, _) = accept(listener).map_err(|_| "the wrong listener was chosen")?;
            sockopt_close(&[client, conn]);
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/dual-stack",
    smoke_abi_dual_stack_tcp_prefers_an_inet_listener
);

const NIC: &str = "abi-dual";
const NIC_ADDR: [u8; 4] = [198, 18, 146, 1];
const PEER: [u8; 4] = [198, 18, 146, 2];
const PEER_MAC: [u8; 6] = [2, 0, 0, 0, 146, 2];

static TX: narf_lib::sync::IrqSafeSpinLock<Vec<Vec<u8>>> =
    narf_lib::sync::IrqSafeSpinLock::new(Vec::new());

fn capture(frame: &[u8], _meta: narf_net::TxMeta) -> Result<(), ()> {
    TX.lock().push(frame.to_vec());
    Ok(())
}

/// Run `test` with the device [`NIC`] at [`NIC_ADDR`]/24, which knows [`PEER`].
fn with_nic(test: fn() -> Result<(), &'static str>) -> TestResult {
    with_setup(|| {
        narf_net::iface::register(NIC, [2, 0, 0, 0, 146, 1], capture);
        narf_net::iface::set_link_state(NIC, true);
        narf_net::iface::add_addr(NIC, NIC_ADDR, 24);
        narf_net::arp_cache::insert(NIC, PEER, PEER_MAC);
        TX.lock().clear();
        let result = test();
        narf_net::iface::unregister(NIC);
        TX.lock().clear();
        result
    })
}

/// The IPv4 packets with `protocol` between [`NIC_ADDR`] and [`PEER`] that left
/// since the last call, from their transport headers on.
fn sent(protocol: u8) -> Vec<Vec<u8>> {
    let frames = core::mem::take(&mut *TX.lock());
    frames
        .iter()
        .filter(|f| f.len() >= 42 && f[12..14] == [8, 0] && f[23] == protocol)
        .filter(|f| f[26..30] == NIC_ADDR && f[30..34] == PEER)
        .map(|f| f[34..].to_vec())
        .collect()
}

/// A TCP segment from [`PEER`] arrives.
fn segment(ports: (u16, u16), seq: u32, ack: u32, flags: u8) {
    let mut header = narf_net::pkt_tcp::TcpHeader {
        src_port: ports.0,
        dst_port: ports.1,
        sequence: seq,
        acknowledgement: ack,
        header_len: 20,
        flags,
        window: 65535,
        ..Default::default()
    };
    header.checksum = narf_net::pkt_tcp::ipv4_pseudo_checksum(PEER, NIC_ADDR, &header.encode());
    narf_net::tcp::core::handle_segment(PEER, NIC_ADDR, &header.encode());
}

/// An AF_INET6 socket opens and accepts IPv4 connections of another host: the
/// segments are IPv4 ones, the names v4-mapped.
fn tcp_with_a_peer() -> Result<(), &'static str> {
    const PORT: u16 = 46_213;
    const SYN: u8 = 2;
    const RST: u8 = 4;
    const ACK: u8 = 16;
    let listener = listening(At::Inet6(ANY6), PORT)?;
    segment((700, PORT), 100, 0, SYN);
    let answers = sent(6);
    let [answer] = answers.as_slice() else {
        return Err("a SYN to a listener on :: was not answered once");
    };
    if answer[13] != SYN | ACK {
        return Err("a listener on :: refused an IPv4 SYN");
    }
    let iss = u32::from_be_bytes([answer[4], answer[5], answer[6], answer[7]]);
    segment((700, PORT), 101, iss.wrapping_add(1), ACK);
    let (conn, from) = accept(listener)?;
    let peer = (AF_INET6, mapped(PEER), 700);
    if from != peer || name(conn, true)? != peer {
        return Err("an IPv4 peer is not a v4-mapped one of the accepted socket");
    }
    if name(conn, false)? != (AF_INET6, mapped(NIC_ADDR), PORT) {
        return Err("the accepted socket does not have the v4-mapped address");
    }
    segment((700, PORT), 101, 0, RST);
    sockopt_close(&[conn, listener]);
    let _ = sent(6);

    let own = At::Inet6(mapped(NIC_ADDR));
    let client = bound(own, SOCK_STREAM, PORT + 1)?;
    if connect_at(client, At::Inet6(mapped(PEER)), 80) != Some(EINPROGRESS) {
        return Err("connect to a v4-mapped address of another host failed");
    }
    let syns = sent(6);
    let [port_high, port_low] = (PORT + 1).to_be_bytes();
    if !matches!(syns.as_slice(), [syn] if syn[13] & (SYN | ACK) == SYN
        && syn[..4] == [port_high, port_low, 0, 80])
    {
        return Err("connect did not send one IPv4 SYN from the bound port");
    }
    if name(client, false)? != (AF_INET6, mapped(NIC_ADDR), PORT + 1) {
        return Err("the connecting socket lost its v4-mapped address");
    }
    sockopt_close(&[client]);
    Ok(())
}
fn smoke_abi_dual_stack_tcp_with_a_peer() -> TestResult {
    with_nic(tcp_with_a_peer)
}
kernel_test_in!(
    "syscall_abi/dual-stack",
    smoke_abi_dual_stack_tcp_with_a_peer
);
