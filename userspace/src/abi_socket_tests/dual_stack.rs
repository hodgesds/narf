// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Related Linux source: net/ipv6/af_inet6.c (inet6_create, __inet6_bind),
// net/ipv4/inet_connection_sock.c (inet_rcv_saddr_equal), net/ipv6/tcp_ipv6.c
// (tcp_v6_connect, tcp_v6_mapped_child), net/ipv6/udp.c (udpv6_sendmsg),
// net/ipv6/datagram.c (__ip6_datagram_connect, ipv6_recv_error,
// ip6_datagram_recv_common_ctl), net/ipv6/ipv6_sockglue.c (IPV6_ADDRFORM).
// Linux kernel credits: see LICENSES.md.

//! AF_INET6 sockets that serve IPv4 as well: the ports they share with AF_INET
//! ones, `IPV6_V6ONLY`, the IPv4 connections they open and accept, the IPv4
//! datagrams they send and get, what they read about those, and
//! `IPV6_ADDRFORM`.

use super::*;
use crate::abi_proc2_tests::read_proc_file;
use crate::socket::SocketFile;
use alloc::vec::Vec;

mod alt_proto;
mod diag;
mod error_queue;
mod headers;
mod listener;
mod original_dst;
mod path_mtu;
mod ping6;
mod pkt_options;
mod raw;
mod receive_headers;
mod reset;
mod send_messages;
mod timestamps;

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
    if make_inet(conn)? != 0
        || name(conn, true)? != (AF_INET, mapped(PEER), 700)
        || name(conn, false)? != (AF_INET, mapped(NIC_ADDR), PORT)
    {
        return Err("IPV6_ADDRFORM did not make the connection an AF_INET one");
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

/// sendmsg(2) to `to`, empty for none, with the control messages `control`.
fn send_to(fd: u64, payload: &[u8], to: &[u8], control: &[(i32, i32, &[u8])]) -> Option<i64> {
    let mut ctrl = Vec::new();
    for (level, kind, data) in control {
        ctrl.extend_from_slice(&(16 + data.len() as u64).to_ne_bytes());
        ctrl.extend_from_slice(&level.to_ne_bytes());
        ctrl.extend_from_slice(&kind.to_ne_bytes());
        ctrl.extend_from_slice(data);
        ctrl.resize(ctrl.len().next_multiple_of(8), 0);
    }
    let iov = [payload.as_ptr() as u64, payload.len() as u64];
    let msg = [
        if to.is_empty() { 0 } else { to.as_ptr() as u64 },
        to.len() as u64,
        iov.as_ptr() as u64,
        1,
        if ctrl.is_empty() {
            0
        } else {
            ctrl.as_ptr() as u64
        },
        ctrl.len() as u64,
        0,
    ];
    call(Syscall::SocketSendMsg.raw(), a2(fd, msg.as_ptr() as u64, 0))
}

/// What recvmsg(2) gives of one datagram: its length, who sent it, the data and
/// the control messages by level and type.
struct Message {
    len: usize,
    from: Name,
    data: [u8; 16],
    control: Vec<(i32, i32, Vec<u8>)>,
}

/// The next datagram, `None` where there is none.
fn receive(fd: u64) -> Result<Option<Message>, &'static str> {
    receive_by(fd, 0)
}

/// [`receive`] with `flags`.
fn receive_by(fd: u64, flags: u64) -> Result<Option<Message>, &'static str> {
    let (mut name, mut data, mut ctrl) = ([0u8; 28], [0u8; 16], [0u8; 256]);
    let iov = [data.as_mut_ptr() as u64, data.len() as u64];
    let mut msg = [
        name.as_mut_ptr() as u64,
        name.len() as u64,
        iov.as_ptr() as u64,
        1,
        ctrl.as_mut_ptr() as u64,
        ctrl.len() as u64,
        0,
    ];
    let args = a2(fd, msg.as_mut_ptr() as u64, MSG_DONTWAIT | flags);
    match call(Syscall::SocketRecvMsg.raw(), args) {
        Some(n) if n >= 0 => Ok(Some(Message {
            len: n as usize,
            from: name_of(&name),
            data,
            control: control_messages(&ctrl[..(msg[5] as usize).min(ctrl.len())]),
        })),
        Some(EAGAIN) => Ok(None),
        _ => Err("recvmsg failed"),
    }
}

fn control_messages(mut ctrl: &[u8]) -> Vec<(i32, i32, Vec<u8>)> {
    let mut found = Vec::new();
    while let Some((header, _)) = ctrl.split_first_chunk::<16>() {
        let int = |at: usize| [header[at], header[at + 1], header[at + 2], header[at + 3]];
        let len = u32::from_ne_bytes(int(0)) as usize;
        let Some(data) = ctrl.get(16..len) else {
            break;
        };
        found.push((
            i32::from_ne_bytes(int(8)),
            i32::from_ne_bytes(int(12)),
            data.to_vec(),
        ));
        ctrl = ctrl.get(len.next_multiple_of(8)..).unwrap_or(&[]);
    }
    found
}

/// A datagram with `text` from `from` is the next one of `fd`.
fn expect_datagram(fd: u64, text: &[u8], from: Name) -> Result<(), &'static str> {
    match receive(fd)? {
        Some(got) if got.data[..got.len] != *text => Err("another datagram arrived"),
        Some(got) if got.from != from => Err("the sender is not named in the receiver's family"),
        Some(_) => Ok(()),
        None => Err("the datagram did not arrive"),
    }
}

/// The sockaddr of `at`, of the family that it has.
fn sockaddr(at: At, port: u16) -> Vec<u8> {
    match at {
        At::Inet(ip) => sockaddr_in(u32::from_be_bytes(ip), port).to_vec(),
        At::Inet6(ip) | At::Only6(ip) => sockaddr_in6(ip, port, 0).to_vec(),
    }
}

fn family(at: At) -> u64 {
    match at {
        At::Inet(_) => AF_INET,
        At::Inet6(_) | At::Only6(_) => AF_INET6,
    }
}

/// `udpv6_sendmsg`, `__udp4_lib_lookup`: IPv4 datagrams within the host go
/// between sockets of both families, unconnected and connected ones, and each
/// socket has the other's address in its own family.
fn smoke_abi_dual_stack_udp_within_the_host() -> TestResult {
    const PORT: u16 = 46_220;
    with_setup(|| {
        let ip = mapped(LOOP4);
        for (server, client) in [
            (At::Inet6(ANY6), At::Inet(LOOP4)),
            (At::Inet6(ANY6), At::Inet6(ip)),
            (At::Inet6(ip), At::Inet(LOOP4)),
            (At::Inet([0; 4]), At::Inet6(ip)),
            // `::ffff:0.0.0.0` is this host.
            (At::Inet([0; 4]), At::Inet6(mapped([0; 4]))),
        ] {
            let rx = bound(server, SOCK_DGRAM, PORT)?;
            let tx = socket_for(client, SOCK_DGRAM)?;
            if sockopt_sendto(tx, b"one", &sockaddr(client, PORT)) != Some(3) {
                return Err("sendto failed");
            }
            let port = name(tx, false)?.2;
            expect_datagram(rx, b"one", (family(server), ip, port))?;
            let back = match server {
                At::Inet(_) => At::Inet(LOOP4),
                _ => At::Inet6(ip),
            };
            if sockopt_sendto(rx, b"two", &sockaddr(back, port)) != Some(3) {
                return Err("the answer could not be sent");
            }
            expect_datagram(tx, b"two", (family(client), ip, PORT))?;

            if connect_at(tx, client, PORT) != Some(0)
                || name(tx, true)? != (family(client), ip, PORT)
                || name(tx, false)? != (family(client), ip, port)
            {
                return Err("connect does not give both names in the socket's family");
            }
            if send_to(tx, b"three", &[], &[]) != Some(5) {
                return Err("send on a connected socket failed");
            }
            expect_datagram(rx, b"three", (family(server), ip, port))?;
            if call(Syscall::SocketShutdown.raw(), a1(tx, 1)) != Some(0) {
                return Err("shutdown of a connected socket failed");
            }
            sockopt_close(&[rx, tx]);
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/dual-stack",
    smoke_abi_dual_stack_udp_within_the_host
);

/// `udpv6_sendmsg`, `__ip6_datagram_connect`: which destinations an AF_INET6
/// socket has. An AF_INET sockaddr is one, AF_UNSPEC is no address, and an
/// IPv6-only socket and one with an IPv4 source keep to their own family.
fn smoke_abi_dual_stack_udp_destinations() -> TestResult {
    const PORT: u16 = 46_221;
    with_setup(|| {
        let to4 = sockaddr(At::Inet(LOOP4), PORT);
        let to_mapped = sockaddr(At::Inet6(mapped(LOOP4)), PORT);
        let to6 = sockaddr(At::Inet6(LOOP6), PORT);
        let to_any = sockaddr(At::Inet6(ANY6), PORT);
        let unspec = [0u8; 28];
        let mut unix = [0u8; 28];
        unix[0] = AF_UNIX as u8;
        let rx = bound(At::Inet([0; 4]), SOCK_DGRAM, PORT)?;

        let dual = socket_for(At::Inet6(ANY6), SOCK_DGRAM)?;
        if sockopt_sendto(dual, b"none", &unspec) != Some(EDESTADDRREQ)
            || sockopt_sendto(dual, b"unix", &unix) != Some(EINVAL)
            || sockopt_sendto(dual, b"inet", &to4) != Some(4)
        {
            return Err("a sockaddr of another family is not taken as Linux does");
        }
        let own = (AF_INET, mapped(LOOP4), name(dual, false)?.2);
        expect_datagram(rx, b"inet", own)?;
        if connect_to(dual, &to4) != Some(0)
            || name(dual, true)? != (AF_INET6, mapped(LOOP4), PORT)
            || sockopt_sendto(dual, b"peer", &unspec) != Some(4)
        {
            return Err("connect does not take an AF_INET sockaddr");
        }
        expect_datagram(rx, b"peer", own)?;
        if connect_to(dual, &to6) != Some(EAFNOSUPPORT)
            || name(dual, true)? != (AF_INET6, mapped(LOOP4), PORT)
        {
            return Err("a socket with an IPv4 source connects to an IPv6 address");
        }

        let only = socket_for(At::Only6(ANY6), SOCK_DGRAM)?;
        let native = bound(At::Inet6(LOOP6), SOCK_DGRAM, PORT + 1)?;
        for socket in [only, native] {
            if sockopt_sendto(socket, b"x", &to_mapped) != Some(ENETUNREACH)
                || sockopt_sendto(socket, b"x", &to4) != Some(ENETUNREACH)
                || connect_to(socket, &to_mapped) != Some(ENETUNREACH)
                || connect_to(socket, &to4) != Some(EAFNOSUPPORT)
            {
                return Err("an IPv6-only socket reaches an IPv4 address");
            }
        }

        let inet = bound(At::Inet6(mapped(OTHER4)), SOCK_DGRAM, PORT + 1)?;
        if sockopt_sendto(inet, b"x", &to6) != Some(EAFNOSUPPORT)
            || connect_to(inet, &to6) != Some(EAFNOSUPPORT)
            || sockopt_sendto(inet, b"any", &to_any) != Some(3)
        {
            return Err("a socket bound to an IPv4 address does not keep to IPv4");
        }
        expect_datagram(rx, b"any", (AF_INET, mapped(OTHER4), PORT + 1))?;
        if receive(rx)?.is_some() {
            return Err("a refused datagram arrived");
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/dual-stack",
    smoke_abi_dual_stack_udp_destinations
);

/// `ip_cmsg_send`: the source of a datagram to an IPv4 address comes from
/// IP_PKTINFO or from IPV6_PKTINFO, where it has to be a v4-mapped one. In both
/// families it is an address of this host (`ip_route_output_key_hash_rcu`,
/// `ip6_datagram_send_ctl`).
fn smoke_abi_dual_stack_udp_pktinfo_source() -> TestResult {
    const PORT: u16 = 46_222;
    const IPV6_PKTINFO: i32 = 50;
    let pktinfo6 = |ip: [u8; 16]| {
        let mut info = [0u8; 20];
        info[..16].copy_from_slice(&ip);
        info
    };
    with_setup(|| {
        let rx = bound(At::Inet([0; 4]), SOCK_DGRAM, PORT)?;
        let tx = bound(At::Inet6(ANY6), SOCK_DGRAM, PORT + 1)?;
        let to = sockaddr(At::Inet6(mapped(LOOP4)), PORT);
        let mut pktinfo = [0u8; 12];
        pktinfo[4..8].copy_from_slice(&OTHER4);
        let mapped_source = pktinfo6(mapped(OTHER4));
        let from = (AF_INET, mapped(OTHER4), PORT + 1);
        if send_to(tx, b"six", &to, &[(41, IPV6_PKTINFO, &mapped_source)]) != Some(3) {
            return Err("IPV6_PKTINFO with a v4-mapped source failed");
        }
        expect_datagram(rx, b"six", from)?;
        let control: &[(i32, i32, &[u8])] = &[(0, so::IP_PKTINFO as i32, &pktinfo)];
        if send_to(tx, b"four", &to, control) != Some(4) {
            return Err("IP_PKTINFO on an AF_INET6 socket failed");
        }
        expect_datagram(rx, b"four", from)?;
        for source in [LOOP6, ANY6] {
            if send_to(tx, b"x", &to, &[(41, IPV6_PKTINFO, &pktinfo6(source))]) != Some(EINVAL) {
                return Err("an IPv6 source for an IPv4 datagram is not EINVAL");
            }
        }

        let inet = socket_for(At::Inet(LOOP4), SOCK_DGRAM)?;
        let to4 = sockaddr(At::Inet(LOOP4), PORT);
        for (source, refused) in [
            (PEER, ENETUNREACH),
            ([255; 4], EINVAL),
            ([224, 0, 0, 1], EINVAL),
        ] {
            pktinfo[4..8].copy_from_slice(&source);
            let control: &[(i32, i32, &[u8])] = &[(0, so::IP_PKTINFO as i32, &pktinfo)];
            if send_to(inet, b"x", &to4, control) != Some(refused)
                || send_to(tx, b"x", &to, control) != Some(refused)
            {
                return Err("IP_PKTINFO names an IPv4 source that this host does not have");
            }
        }
        let native = bound(At::Inet6(LOOP6), SOCK_DGRAM, PORT + 2)?;
        let to6 = sockaddr(At::Inet6(LOOP6), PORT + 2);
        let elsewhere = pktinfo6([0x20, 1, 0xd, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
        if send_to(tx, b"x", &to6, &[(41, IPV6_PKTINFO, &elsewhere)]) != Some(EINVAL)
            || send_to(tx, b"own", &to6, &[(41, IPV6_PKTINFO, &pktinfo6(LOOP6))]) != Some(3)
        {
            return Err("IPV6_PKTINFO does not name the addresses of this host alone");
        }
        expect_datagram(native, b"own", (AF_INET6, LOOP6, PORT + 1))?;
        if receive(rx)?.is_some() {
            return Err("a refused datagram arrived");
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/dual-stack",
    smoke_abi_dual_stack_udp_pktinfo_source
);

/// `compute_score`, `__udp4_lib_mcast_deliver`: an AF_INET socket gets an IPv4
/// datagram before one on `::`, a connected one of either family before both,
/// and a datagram to a group goes to the members of both families.
fn smoke_abi_dual_stack_udp_who_gets_it() -> TestResult {
    const PORT: u16 = 46_223;
    with_setup(|| {
        // The datagram to the group asks lo for its MTU.
        let _devices = broadcast_devices()?;
        let shared = |at: At| -> Result<u64, &'static str> {
            let fd = socket_for(at, SOCK_DGRAM)?;
            if sockopt_set_int(fd, SOL_SOCKET, SO_REUSEADDR, 1)? != 0
                || bind_at(fd, at, PORT) != Some(0)
            {
                return Err("SO_REUSEADDR does not share the port");
            }
            Ok(fd)
        };
        let inet = shared(At::Inet([0; 4]))?;
        let dual = shared(At::Inet6(ANY6))?;
        let connected = shared(At::Inet6(ANY6))?;
        let peer = bound(At::Inet6(mapped(LOOP4)), SOCK_DGRAM, PORT + 1)?;
        let other = bound(At::Inet(LOOP4), SOCK_DGRAM, PORT + 2)?;
        if connect_at(connected, At::Inet6(mapped(LOOP4)), PORT + 1) != Some(0) {
            return Err("connect failed");
        }
        let to = sockaddr(At::Inet(LOOP4), PORT);
        let _ = sockopt_sendto(other, b"other", &to);
        let _ = sockopt_sendto(peer, b"peer", &to);
        let names = [(AF_INET, PORT + 2), (AF_INET6, PORT + 1)];
        let [stranger, friend] = names.map(|(family, port)| (family, mapped(LOOP4), port));
        expect_datagram(inet, b"other", stranger)?;
        expect_datagram(connected, b"peer", friend)?;
        if receive(dual)?.is_some() {
            return Err("a socket on :: got the datagram of another");
        }

        let only = shared(At::Only6(ANY6))?;
        for fd in [inet, dual, only] {
            let member = ip_mreqn(so::MDNS_V4, 0, 1);
            if sockopt_set(fd, so::IPPROTO_IP, so::IP_ADD_MEMBERSHIP, &member)? != 0 {
                return Err("IP_ADD_MEMBERSHIP failed");
            }
        }
        let by_lo = ip_mreqn(0, 0, 1);
        if sockopt_set(peer, so::IPPROTO_IP, so::IP_MULTICAST_IF, &by_lo)? != 0 {
            return Err("IP_MULTICAST_IF failed");
        }
        let group = mapped(so::MDNS_V4.to_be_bytes());
        if sockopt_sendto(peer, b"all", &sockaddr(At::Inet6(group), PORT)) != Some(3) {
            return Err("sendto a v4-mapped group failed");
        }
        expect_datagram(inet, b"all", (AF_INET, mapped(LOOP4), PORT + 1))?;
        expect_datagram(dual, b"all", friend)?;
        if receive(only)?.is_some() {
            return Err("an IPv6-only socket got an IPv4 datagram");
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/dual-stack",
    smoke_abi_dual_stack_udp_who_gets_it
);

/// `udp_reuseport_add_sock`: the sockets of one user share the datagrams to a
/// port by SO_REUSEPORT. Those of another user on it are not of their group.
fn smoke_abi_dual_stack_reuseport_group_has_one_user() -> TestResult {
    const PORT: u16 = 46_225;
    const SENDERS: u16 = 16;
    let sharing = |at: At| -> Result<u64, &'static str> {
        let fd = socket_for(at, SOCK_DGRAM)?;
        for option in [SO_REUSEADDR, so::SO_REUSEPORT] {
            if sockopt_set_int(fd, SOL_SOCKET, option, 1)? != 0 {
                return Err("setsockopt failed");
            }
        }
        if bind_at(fd, at, PORT) != Some(0) {
            return Err("SO_REUSEADDR does not share the port");
        }
        Ok(fd)
    };
    let count = |fd: u64| -> Result<u16, &'static str> {
        let mut datagrams = 0;
        while receive(fd)?.is_some() {
            datagrams += 1;
        }
        Ok(datagrams)
    };
    with_setup(|| {
        let ats = [At::Inet([0; 4]), At::Inet6(ANY6)];
        let mut firsts = [0u64; 2];
        for (fd, at) in firsts.iter_mut().zip(ats) {
            *fd = sharing(at)?;
        }
        drop_to_unprivileged_uid()?;
        for (first, (at, to)) in firsts
            .into_iter()
            .zip(ats.into_iter().zip([At::Inet(LOOP4), At::Inet6(LOOP6)]))
        {
            let mine = [sharing(at)?, sharing(at)?];
            for sender in 1..=SENDERS {
                let tx = bound(to, SOCK_DGRAM, PORT + sender)?;
                if sockopt_sendto(tx, b"x", &sockaddr(to, PORT)) != Some(1) {
                    return Err("sendto failed");
                }
                sockopt_close(&[tx]);
            }
            let [one, two] = [count(mine[0])?, count(mine[1])?];
            if one == 0 || two == 0 || one + two != SENDERS || count(first)? != 0 {
                return Err("the group is not the sockets of one user");
            }
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/dual-stack",
    smoke_abi_dual_stack_reuseport_group_has_one_user
);

/// [`PEER`] says that nothing listens at its port 53, to which `local_port` of
/// [`NIC_ADDR`] sent a datagram.
fn port_unreachable(local_port: u16) {
    SocketFile::deliver_udp_icmp_error(&narf_net::udp_sock::UdpIcmpError {
        net_ns_id: 0,
        local_ip: NIC_ADDR,
        local_port,
        peer_ip: PEER,
        peer_port: 53,
        icmp_type: 3,
        icmp_code: 3,
        errno: (-ECONNREFUSED) as u32,
        info: 0,
        offender_ip: PEER,
        payload: Vec::new(),
        rx: Default::default(),
    });
}

/// An AF_INET6 socket and a peer on the network: its datagrams leave as IPv4
/// ones, an ICMP error about them reaches it, and a broadcast goes to the
/// sockets of both families.
fn udp_with_a_peer() -> Result<(), &'static str> {
    const PORT: u16 = 46_224;
    let dual = bound(At::Inet6(ANY6), SOCK_DGRAM, PORT)?;
    if connect_at(dual, At::Inet6(mapped(PEER)), 53) != Some(0)
        || name(dual, false)? != (AF_INET6, mapped(NIC_ADDR), PORT)
    {
        return Err("connect does not take the route's IPv4 source");
    }
    if send_to(dual, b"question", &[], &[]) != Some(8) {
        return Err("send failed");
    }
    let [port_high, port_low] = PORT.to_be_bytes();
    let left = sent(17);
    if !matches!(left.as_slice(), [udp] if udp[..4] == [port_high, port_low, 0, 53]
        && udp[8..16] == *b"question")
    {
        return Err("the datagram did not leave as one IPv4 datagram");
    }
    port_unreachable(PORT);
    let error = sockopt_get_int(dual, SOL_SOCKET, 4)?;
    if i64::from(error) != -ECONNREFUSED {
        return Err("a connected AF_INET6 socket did not hear of an ICMP error");
    }
    sockopt_close(&[dual]);

    let sockets = [At::Inet([0; 4]), At::Inet6(ANY6), At::Only6(ANY6)];
    let mut fds = [0u64; 3];
    for (fd, at) in fds.iter_mut().zip(sockets) {
        *fd = socket_for(at, SOCK_DGRAM)?;
        if sockopt_set_int(*fd, SOL_SOCKET, SO_REUSEADDR, 1)? != 0
            || bind_at(*fd, at, PORT) != Some(0)
        {
            return Err("SO_REUSEADDR does not share the port");
        }
    }
    let taken = crate::socket::deliver_wire_datagram(
        0,
        &PEER,
        53,
        &[255; 4],
        PORT,
        b"all",
        0,
        narf_net::udp_sock::RxIpMeta::default(),
    );
    if !taken {
        return Err("a broadcast was not taken");
    }
    expect_datagram(fds[0], b"all", (AF_INET, mapped(PEER), 53))?;
    expect_datagram(fds[1], b"all", (AF_INET6, mapped(PEER), 53))?;
    if receive(fds[2])?.is_some() {
        return Err("an IPv6-only socket got an IPv4 broadcast");
    }
    sockopt_close(&fds);
    Ok(())
}
fn smoke_abi_dual_stack_udp_with_a_peer() -> TestResult {
    with_nic(udp_with_a_peer)
}
kernel_test_in!(
    "syscall_abi/dual-stack",
    smoke_abi_dual_stack_udp_with_a_peer
);

/// `ip_cmsg_send`: the IP_TTL and IP_TOS messages of a sendmsg go for the
/// datagram that it sends over IPv4. One of another length or out of range is
/// EINVAL, as is a kind that Linux does not know, and none counts over IPv6.
fn udp_header_by_control_message() -> Result<(), &'static str> {
    const PORT: u16 = 46_226;
    const IP_TOS: i32 = 1;
    const IP_TTL: i32 = 2;
    // The TOS and the TTL of what left.
    let headers = || -> Vec<[u8; 2]> {
        let frames = core::mem::take(&mut *TX.lock());
        let ipv4 = frames
            .iter()
            .filter(|f| f.len() >= 42 && f[12..14] == [8, 0]);
        let udp = ipv4.filter(|f| f[23] == 17);
        udp.map(|f| [f[15], f[22]]).collect()
    };
    let inet = bound(At::Inet([0; 4]), SOCK_DGRAM, PORT)?;
    let dual = bound(At::Inet6(ANY6), SOCK_DGRAM, PORT + 1)?;
    for (fd, at) in [(inet, At::Inet(PEER)), (dual, At::Inet6(mapped(PEER)))] {
        let to = sockaddr(at, 53);
        let (ttl, tos) = (7i32.to_ne_bytes(), 0xb8i32.to_ne_bytes());
        if send_to(fd, b"x", &to, &[(0, IP_TTL, &ttl), (0, IP_TOS, &tos)]) != Some(1)
            || send_to(fd, b"x", &to, &[(0, IP_TOS, &[3])]) != Some(1)
            || send_to(fd, b"x", &to, &[]) != Some(1)
        {
            return Err("sendmsg with IP_TTL or IP_TOS failed");
        }
        if headers() != [[0xb8, 7], [3, 64], [0, 64]] {
            return Err("IP_TTL and IP_TOS are not those of one datagram");
        }
        for (kind, value) in [
            (IP_TTL, 0),
            (IP_TTL, 256),
            (IP_TOS, 256),
            (IP_TOS, -1),
            (99, 1),
        ] {
            if send_to(fd, b"x", &to, &[(0, kind, &i32::to_ne_bytes(value))]) != Some(EINVAL) {
                return Err("a SOL_IP message that Linux refuses is not EINVAL");
            }
        }
        if send_to(fd, b"x", &to, &[(0, IP_TTL, &[7])]) != Some(EINVAL) {
            return Err("IP_TTL of one byte is not EINVAL");
        }
    }
    let to6 = sockaddr(At::Inet6(LOOP6), PORT + 1);
    if send_to(dual, b"six", &to6, &[(0, IP_TTL, &[0; 4])]) != Some(3) {
        return Err("a SOL_IP message counts for an IPv6 datagram");
    }
    sockopt_close(&[inet, dual]);
    Ok(())
}
fn smoke_abi_dual_stack_udp_header_by_control_message() -> TestResult {
    with_nic(udp_header_by_control_message)
}
kernel_test_in!(
    "syscall_abi/dual-stack",
    smoke_abi_dual_stack_udp_header_by_control_message
);

/// `udpv6_recvmsg`: a datagram that came over IPv4 has IPV6_PKTINFO with the
/// v4-mapped address, and then the control messages of IPv4. One that came over
/// IPv6 has those of IPv6 alone, IPV6_ORIGDSTADDR included.
fn smoke_abi_dual_stack_receive_control_messages() -> TestResult {
    const PORT: u16 = 46_230;
    const IP_RECVTOS: u64 = 13;
    const IP_RECVORIGDSTADDR: u64 = 20;
    const IPV6_RECVORIGDSTADDR: u64 = 74;
    with_setup(|| {
        let rx = bound(At::Inet6(ANY6), SOCK_DGRAM, PORT)?;
        for (level, option) in [
            (so::IPPROTO_IPV6, so::IPV6_RECVPKTINFO),
            (so::IPPROTO_IPV6, so::IPV6_RECVHOPLIMIT),
            (so::IPPROTO_IPV6, so::IPV6_RECVTCLASS),
            (so::IPPROTO_IPV6, IPV6_RECVORIGDSTADDR),
            (so::IPPROTO_IP, so::IP_PKTINFO),
            (so::IPPROTO_IP, so::IP_RECVTTL),
            (so::IPPROTO_IP, IP_RECVTOS),
            (so::IPPROTO_IP, IP_RECVORIGDSTADDR),
        ] {
            if sockopt_set_int(rx, level, option, 1)? != 0 {
                return Err("a receive option was refused");
            }
        }
        let over4 = [(41, 50), (0, 8), (0, 2), (0, 1), (0, 20)];
        let over6 = [(41, 50), (41, 52), (41, 67), (41, 74)];
        for (to, ip, wanted) in [
            (At::Inet(LOOP4), mapped(LOOP4), &over4[..]),
            (At::Inet6(LOOP6), LOOP6, &over6[..]),
        ] {
            let tx = socket_for(to, SOCK_DGRAM)?;
            if sockopt_sendto(tx, b"data", &sockaddr(to, PORT)) != Some(4) {
                return Err("sendto failed");
            }
            sockopt_close(&[tx]);
            let got = receive(rx)?.ok_or("the datagram did not arrive")?;
            let kinds: Vec<(i32, i32)> = got
                .control
                .iter()
                .map(|(level, kind, _)| (*level, *kind))
                .collect();
            if kinds != wanted {
                return Err("the control messages are not those of the datagram's family");
            }
            let info = &got.control[0].2;
            if info[..16] != ip || info[16..] != 1u32.to_ne_bytes() {
                return Err("IPV6_PKTINFO does not name the destination and lo");
            }
            if got.control[wanted.len() - 1].2 != sockaddr(to, PORT) {
                return Err("the original destination is not where the datagram went");
            }
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/dual-stack",
    smoke_abi_dual_stack_receive_control_messages
);

const MSG_ERRQUEUE: u64 = 0x2000;

/// `ipv6_recv_error`: what the error queue (IP_RECVERR) of an AF_INET6 socket
/// says of an IPv4 datagram is IPV6_RECVERR with v4-mapped addresses.
fn smoke_abi_dual_stack_error_queue() -> TestResult {
    const PORT: u16 = 46_231;
    with_setup(|| {
        let mapped_peer = sockaddr(At::Inet6(mapped(PEER)), 0);
        let peer = sockaddr(At::Inet(PEER), 0);
        for (at, kind, offender) in [
            (At::Inet6(ANY6), (41, 25), mapped_peer),
            (At::Inet([0; 4]), (0, 11), peer),
        ] {
            let fd = bound(at, SOCK_DGRAM, PORT)?;
            if sockopt_set_int(fd, so::IPPROTO_IP, so::IP_RECVERR, 1)? != 0 {
                return Err("IP_RECVERR failed");
            }
            port_unreachable(PORT);
            let got = receive_by(fd, MSG_ERRQUEUE)?.ok_or("no error was queued")?;
            if got.from != (family(at), mapped(PEER), 53) {
                return Err("the error does not name the destination in the socket's family");
            }
            let mut wanted = ((-ECONNREFUSED) as u32).to_ne_bytes().to_vec();
            // SO_EE_ORIGIN_ICMP, the type and the code; ee_info and ee_data.
            wanted.extend_from_slice(&[2, 3, 3, 0]);
            wanted.extend_from_slice(&[0; 8]);
            wanted.extend_from_slice(&offender);
            if got.control != [(kind.0, kind.1, wanted)] {
                return Err("the error is not one of the socket's family");
            }
            sockopt_close(&[fd]);
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi/dual-stack", smoke_abi_dual_stack_error_queue);

const SO_DOMAIN: u64 = 39;
const IPV6_ADDRFORM: u64 = 1;

/// `IPV6_ADDRFORM` with AF_INET.
fn make_inet(fd: u64) -> Result<i64, &'static str> {
    sockopt_set_int(fd, so::IPPROTO_IPV6, IPV6_ADDRFORM, AF_INET as i32)
}

/// The socket is an AF_INET one with the addresses 127.0.0.1 and the ports `own`
/// and `peer`.
fn expect_inet(fd: u64, own: u16, peer: u16) -> Result<(), &'static str> {
    if sockopt_get_int(fd, SOL_SOCKET, SO_DOMAIN)? != AF_INET as i32
        || name(fd, false)? != (AF_INET, mapped(LOOP4), own)
        || name(fd, true)? != (AF_INET, mapped(LOOP4), peer)
    {
        return Err("IPV6_ADDRFORM did not make an AF_INET socket");
    }
    let mut only = [0u8; 4];
    if sockopt_get(fd, so::IPPROTO_IPV6, so::IPV6_V6ONLY, &mut only)?.0 != EOPNOTSUPP
        || make_inet(fd)? != ENOPROTOOPT
    {
        return Err("an AF_INET socket has IPv6 options");
    }
    Ok(())
}

/// `do_ipv6_setsockopt(IPV6_ADDRFORM)`: only a TCP or UDP socket that is
/// connected to an IPv4 address becomes an AF_INET one, and only to that family.
fn smoke_abi_dual_stack_addrform_errnos() -> TestResult {
    const PORT: u16 = 46_232;
    const IPPROTO_ICMPV6: u64 = 58;
    const TCP_ULP: u64 = 31;
    with_setup(|| {
        for kind in KINDS {
            let server = if kind == SOCK_STREAM {
                listening(At::Inet6(ANY6), PORT)?
            } else {
                bound(At::Inet6(ANY6), kind, PORT)?
            };
            let fd = socket_for(At::Inet6(ANY6), kind)?;
            if make_inet(fd)? != ENOTCONN || make_inet(server)? != ENOTCONN {
                return Err("IPV6_ADDRFORM of an unconnected socket is not ENOTCONN");
            }
            if connect_at(fd, At::Inet6(LOOP6), PORT) != Some(0) {
                return Err("connect to ::1 failed");
            }
            if make_inet(fd)? != EADDRNOTAVAIL || name(fd, true)? != (AF_INET6, LOOP6, PORT) {
                return Err("IPV6_ADDRFORM of a socket with an IPv6 peer is not EADDRNOTAVAIL");
            }
            let to6 = sockopt_set_int(fd, so::IPPROTO_IPV6, IPV6_ADDRFORM, AF_INET6 as i32)?;
            let short = sockopt_set(fd, so::IPPROTO_IPV6, IPV6_ADDRFORM, &[2, 0])?;
            if (to6, short) != (EINVAL, EINVAL) {
                return Err("IPV6_ADDRFORM takes another family than AF_INET");
            }
            sockopt_close(&[fd]);
            if kind == SOCK_STREAM {
                let fd = socket_for(At::Inet6(ANY6), kind)?;
                if connect_at(fd, At::Inet6(mapped(LOOP4)), PORT) != Some(0)
                    || sockopt_set(fd, IPPROTO_TCP, TCP_ULP, b"tls")? != 0
                {
                    return Err("TCP_ULP failed");
                }
                if make_inet(fd)? != EBUSY {
                    return Err("IPV6_ADDRFORM of a socket with a TCP_ULP is not EBUSY");
                }
                sockopt_close(&[fd]);
            }
            sockopt_close(&[server]);
        }
        let raw = match socket_errno(AF_INET6, SOCK_RAW, IPPROTO_ICMPV6)? {
            fd if fd >= 0 => fd as u64,
            _ => return Err("cannot open a raw socket"),
        };
        if make_inet(raw)? != ENOPROTOOPT {
            return Err("IPV6_ADDRFORM of a raw socket is not ENOPROTOOPT");
        }
        // `rawv6_bind`.
        if bind_at(raw, At::Inet6(mapped(LOOP4)), 0) != Some(EADDRNOTAVAIL) {
            return Err("a raw IPv6 socket is bound to an IPv4 address");
        }
        sockopt_close(&[raw]);
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/dual-stack",
    smoke_abi_dual_stack_addrform_errnos
);

/// `IPV6_ADDRFORM` of a UDP socket: it keeps its port, its peer, the IPv4
/// datagrams that wait and the one that is corked, and goes on as an AF_INET
/// socket.
fn smoke_abi_dual_stack_addrform_udp() -> TestResult {
    const PORT: u16 = 46_233;
    const IPPROTO_UDP: u64 = 17;
    const UDP_CORK: u64 = 1;
    with_setup(|| {
        let own = At::Inet(LOOP4);
        let to_own = sockaddr(own, PORT);
        let peer = bound(own, SOCK_DGRAM, PORT + 1)?;
        let native = bound(At::Inet6(LOOP6), SOCK_DGRAM, PORT + 1)?;
        let fd = bound(At::Inet6(ANY6), SOCK_DGRAM, PORT)?;
        if sockopt_sendto(native, b"six", &sockaddr(At::Inet6(LOOP6), PORT)) != Some(3)
            || sockopt_sendto(peer, b"before", &to_own) != Some(6)
            || connect_at(fd, At::Inet6(mapped(LOOP4)), PORT + 1) != Some(0)
        {
            return Err("cannot set the connected socket up");
        }
        let to_mapped = sockaddr(At::Inet6(mapped(LOOP4)), PORT + 1);
        if sockopt_set_int(fd, IPPROTO_UDP, UDP_CORK, 1)? != 0
            || sockopt_sendto(fd, b"corked", &to_mapped) != Some(6)
        {
            return Err("UDP_CORK failed");
        }
        if make_inet(fd)? != 0 {
            return Err("IPV6_ADDRFORM of a UDP socket with an IPv4 peer failed");
        }
        expect_inet(fd, PORT, PORT + 1)?;
        if sockopt_set_int(fd, IPPROTO_UDP, UDP_CORK, 0)? != 0 {
            return Err("UDP_CORK failed");
        }
        expect_datagram(peer, b"corked", (AF_INET, mapped(LOOP4), PORT))?;
        let from = (AF_INET, mapped(LOOP4), PORT + 1);
        expect_datagram(fd, b"before", from)?;
        if sockopt_sendto(peer, b"after", &to_own) != Some(5) {
            return Err("sendto failed");
        }
        expect_datagram(fd, b"after", from)?;
        if send_to(fd, b"answer", &[], &[]) != Some(6) {
            return Err("send failed");
        }
        expect_datagram(peer, b"answer", (AF_INET, mapped(LOOP4), PORT))?;
        if sockopt_sendto(fd, b"x", &to_mapped) != Some(EAFNOSUPPORT) {
            return Err("an AF_INET socket takes an AF_INET6 address");
        }
        let late = socket_for(own, SOCK_DGRAM)?;
        if bind_at(late, own, PORT) != Some(EADDRINUSE) {
            return Err("IPV6_ADDRFORM gave the port away");
        }
        sockopt_close(&[fd]);
        if bind_at(late, own, PORT) != Some(0) {
            return Err("the closed socket kept its port");
        }

        // A datagram that came over IPv6 is gone, and with it what poll says.
        let fd = bound(At::Inet6(ANY6), SOCK_DGRAM, PORT + 2)?;
        if sockopt_sendto(native, b"six", &sockaddr(At::Inet6(LOOP6), PORT + 2)) != Some(3)
            || connect_at(fd, At::Inet6(mapped(LOOP4)), PORT + 1) != Some(0)
            || make_inet(fd)? != 0
        {
            return Err("cannot make the second socket an AF_INET one");
        }
        let mut pfd = [0u8; 8];
        pfd[..4].copy_from_slice(&(fd as u32).to_ne_bytes());
        pfd[4] = 1; // POLLIN
        if call(Syscall::Poll.raw(), a2(pfd.as_mut_ptr() as u64, 1, 0)) != Some(0)
            || receive(fd)?.is_some()
        {
            return Err("an AF_INET socket has a datagram that came over IPv6");
        }
        sockopt_close(&[fd, late, peer, native]);
        Ok(())
    })
}
kernel_test_in!("syscall_abi/dual-stack", smoke_abi_dual_stack_addrform_udp);

/// `IPV6_ADDRFORM` of both ends of a TCP connection within the host: the names
/// are IPv4 ones, and data goes on.
fn smoke_abi_dual_stack_addrform_tcp() -> TestResult {
    const PORT: u16 = 46_235;
    with_setup(|| {
        let listener = listening(At::Inet6(ANY6), PORT)?;
        let client = bound(At::Inet6(ANY6), SOCK_STREAM, PORT + 1)?;
        if connect_at(client, At::Inet6(mapped(LOOP4)), PORT) != Some(0) {
            return Err("connect failed");
        }
        let (conn, _) = accept(listener)?;
        for (fd, own, peer) in [(client, PORT + 1, PORT), (conn, PORT, PORT + 1)] {
            if make_inet(fd)? != 0 {
                return Err("IPV6_ADDRFORM of an IPv4 connection failed");
            }
            expect_inet(fd, own, peer)?;
        }
        let mut buf = [0u8; 8];
        for (tx, rx) in [(client, conn), (conn, client)] {
            let sent = call(
                Syscall::SocketSend.raw(),
                a3(tx, b"data".as_ptr() as u64, 4, 0),
            );
            if sent != Some(4) || sockopt_recv_nb(rx, &mut buf) != Some(4) || buf[..4] != *b"data" {
                return Err("the connection does not carry data any more");
            }
        }
        // It is bound to its port as an AF_INET socket once it is disconnected.
        if connect_to(client, &[0u8; 16]) != Some(0)
            || name(client, false)? != (AF_INET, mapped([0; 4]), PORT + 1)
        {
            return Err("a disconnected socket is not bound as an AF_INET one");
        }
        sockopt_close(&[client, conn, listener]);
        Ok(())
    })
}
kernel_test_in!("syscall_abi/dual-stack", smoke_abi_dual_stack_addrform_tcp);
