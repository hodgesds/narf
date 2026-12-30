// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Related Linux source: net/sctp/ipv6.c (sctp_inet6_cmp_addr, sctp_inet6_af_supported),
// net/sctp/socket.c (sctp_do_bind, sctp_verify_addr), net/mptcp/protocol.c (mptcp_bind,
// mptcp_connect), net/ipv4/inet_connection_sock.c (inet_rcv_saddr_equal).
// Linux kernel credits: see LICENSES.md.

//! SCTP, DCCP and MPTCP sockets of AF_INET6 that serve IPv4 as well.

use super::*;

const SOCK_SEQPACKET: u64 = 5;
const DCCP: u64 = 33;
const SCTP: u64 = 132;
const MPTCP: u64 = 262;
const PROTOCOLS: [(u64, u64); 3] = [
    (SOCK_STREAM, MPTCP),
    (SOCK_DGRAM, DCCP),
    (SOCK_SEQPACKET, SCTP),
];

/// A socket of the family of `at`, not bound yet.
fn open(at: At, (kind, protocol): (u64, u64)) -> Result<u64, &'static str> {
    let args = a2(family(at), kind | SOCK_NONBLOCK, protocol);
    let fd = call(Syscall::SocketOpen.raw(), args)
        .and_then(|fd| u64::try_from(fd).ok())
        .ok_or("a socket did not open")?;
    if matches!(at, At::Only6(_)) && set_v6only(fd, 1)? != 0 {
        return Err("IPV6_V6ONLY failed");
    }
    Ok(fd)
}

fn listener(at: At, which: (u64, u64), port: u16) -> Result<u64, &'static str> {
    let fd = open(at, which)?;
    if bind_at(fd, at, port) != Some(0) || call(Syscall::SocketListen.raw(), a1(fd, 8)) != Some(0) {
        return Err("bind or listen failed");
    }
    Ok(fd)
}

/// A connection to `to` that `listener` accepts, with a message on it and its four names.
fn connected(listener: u64, to: At, which: (u64, u64), port: u16) -> Result<(), &'static str> {
    let ip = match to {
        At::Inet(ip) => mapped(ip),
        At::Inet6(ip) | At::Only6(ip) => ip,
    };
    // SCTP sockets keep the address that they were bound to, any here.
    let sctp = which.1 == SCTP;
    let own = match to {
        At::Inet(_) if sctp => mapped([0; 4]),
        _ if sctp => ANY6,
        _ => ip,
    };
    let client = open(to, which)?;
    if connect_at(client, to, port) != Some(0) {
        return Err("the listener on :: was not reached");
    }
    let (conn, from) = accept(listener)?;
    let local = name(client, false)?;
    if (local.0, local.1) != (family(to), own) || name(client, true)? != (family(to), ip, port) {
        return Err("the client has other names");
    }
    let peer = (AF_INET6, ip, local.2);
    if from != peer || name(conn, true)? != peer {
        return Err("the accepted socket has another peer");
    }
    if name(conn, false)? != (AF_INET6, if sctp { ANY6 } else { ip }, port) {
        return Err("the accepted socket has another address");
    }
    let mut buf = [0u8; 8];
    let (data, room) = (b"dual".as_ptr() as u64, buf.as_mut_ptr() as u64);
    if call(Syscall::SocketSend.raw(), a3(client, data, 4, 0)) != Some(4)
        || call(Syscall::SocketRecv.raw(), a3(conn, room, 8, 0)) != Some(4)
        || &buf[..4] != b"dual"
    {
        return Err("a message did not arrive");
    }
    sockopt_close(&[client]);
    if name(conn, true)? != peer {
        return Err("a peer that closed has lost its name");
    }
    sockopt_close(&[conn]);
    Ok(())
}

/// A listener on `::` takes connections over IPv6, and without `IPV6_V6ONLY` over IPv4,
/// from sockets of either family. The names are v4-mapped in AF_INET6.
fn smoke_abi_dual_stack_other_protocols_take_ipv4() -> TestResult {
    const PORT: u16 = 46_330;
    with_setup(|| {
        for which in PROTOCOLS {
            let own = listener(At::Inet6(ANY6), which, PORT)?;
            for to in [At::Inet(LOOP4), At::Inet6(mapped(LOOP4)), At::Inet6(LOOP6)] {
                connected(own, to, which, PORT)?;
            }
            sockopt_close(&[own]);

            let own = listener(At::Only6(ANY6), which, PORT)?;
            connected(own, At::Inet6(LOOP6), which, PORT)?;
            for to in [At::Inet(LOOP4), At::Inet6(mapped(LOOP4))] {
                let client = open(to, which)?;
                let result = connect_at(client, to, PORT);
                sockopt_close(&[client]);
                if result != Some(ECONNREFUSED) {
                    return Err("a listener with IPV6_V6ONLY took an IPv4 connection");
                }
            }
            sockopt_close(&[own]);

            // An address of one family is none of the other.
            for (at, other) in [
                (At::Inet6(LOOP6), At::Inet(LOOP4)),
                (At::Inet(LOOP4), At::Inet6(LOOP6)),
            ] {
                let own = listener(at, which, PORT)?;
                let client = open(other, which)?;
                let result = connect_at(client, other, PORT);
                sockopt_close(&[client, own]);
                if result != Some(ECONNREFUSED) {
                    return Err("127.0.0.1 and ::1 are one address");
                }
            }
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/dual-stack",
    smoke_abi_dual_stack_other_protocols_take_ipv4
);

/// `inet_rcv_saddr_equal`, and for SCTP `sctp_bind_addr_conflict`: who shares a port.
fn smoke_abi_dual_stack_other_protocols_share_ports() -> TestResult {
    const PORT: u16 = 46_331;
    let any4 = At::Inet([0; 4]);
    let cases = [
        (At::Inet6(ANY6), any4, true, true),
        (At::Inet6(ANY6), At::Inet(LOOP4), true, true),
        (At::Inet6(ANY6), At::Inet6(mapped(LOOP4)), true, true),
        (At::Only6(ANY6), any4, false, false),
        (At::Only6(ANY6), At::Inet6(LOOP6), true, true),
        (At::Inet6(LOOP6), At::Inet(LOOP4), false, false),
        // 0.0.0.0 is any address to an AF_INET6 socket of SCTP.
        (At::Inet6(LOOP6), any4, false, true),
        (At::Inet6(mapped(LOOP4)), At::Inet(LOOP4), true, true),
        (At::Inet6(mapped(LOOP4)), At::Inet(OTHER4), false, false),
    ];
    with_setup(|| {
        for which in PROTOCOLS {
            for (one, two, others, sctp) in cases {
                let expected = if which.1 == SCTP { sctp } else { others };
                for (first, second) in [(one, two), (two, one)] {
                    let (holder, late) = (open(first, which)?, open(second, which)?);
                    let bound = bind_at(holder, first, PORT);
                    let result = bind_at(late, second, PORT);
                    sockopt_close(&[holder, late]);
                    if bound != Some(0) {
                        return Err("bind failed");
                    }
                    if result != Some(if expected { EADDRINUSE } else { 0 }) {
                        return Err("the wrong sockets share a port");
                    }
                }
            }
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/dual-stack",
    smoke_abi_dual_stack_other_protocols_share_ports
);

/// `sctp_sockaddr_af` and `sctp_verify_addr`, `__inet6_bind` and `tcp_v6_connect`: what
/// is wrong with an address, which SCTP says in another way.
fn smoke_abi_dual_stack_other_protocols_errnos() -> TestResult {
    const PORT: u16 = 46_332;
    let ipv4 = At::Inet6(mapped(LOOP4));
    with_setup(|| {
        for which in PROTOCOLS {
            let sctp = which.1 == SCTP;
            let errno = |of_sctp: i64, other: i64| Some(if sctp { of_sctp } else { other });
            let own = listener(At::Inet6(ANY6), which, PORT)?;
            if set_v6only(own, 1)? != EINVAL {
                return Err("IPV6_V6ONLY changed after a bind");
            }

            let only = open(At::Only6(ANY6), which)?;
            if bind_at(only, ipv4, 0) != Some(EINVAL) {
                return Err("an IPv6-only socket was bound to an IPv4 address");
            }
            if connect_at(only, ipv4, PORT) != errno(EINVAL, ENETUNREACH) {
                return Err("an IPv6-only socket went for an IPv4 address");
            }

            let six = open(At::Inet6(LOOP6), which)?;
            if bind_at(six, At::Inet6(LOOP6), 0) != Some(0) {
                return Err("bind to ::1 failed");
            }
            // `__inet6_bind` makes it an IPv6-only one, `sctp_do_bind` does not.
            if v6only(six)? != i32::from(!sctp) {
                return Err("IPV6_V6ONLY after a bind to ::1 is wrong");
            }
            if connect_at(six, ipv4, PORT) != errno(ETIMEDOUT, ENETUNREACH) {
                return Err("a socket on ::1 went for an IPv4 address");
            }

            let four = open(ipv4, which)?;
            if bind_at(four, ipv4, 0) != Some(0) || v6only(four)? != 0 {
                return Err("bind to a v4-mapped address failed");
            }
            if connect_at(four, At::Inet6(LOOP6), PORT) != errno(ETIMEDOUT, EAFNOSUPPORT) {
                return Err("a socket on 127.0.0.1 went for an IPv6 address");
            }
            // An unspecified address is loopback, that of the socket's family.
            if connect_at(four, At::Inet6(ANY6), PORT) != errno(EINVAL, 0) {
                return Err("a connect to :: has another result");
            }
            if !sctp && name(four, true)?.1 != mapped(LOOP4) {
                return Err("a connect to :: from 127.0.0.1 went elsewhere");
            }

            // A sockaddr of the other family.
            let late = open(At::Inet6(ANY6), which)?;
            if bind_at(late, At::Inet(LOOP4), 0) != errno(0, EINVAL) {
                return Err("a sockaddr_in for an AF_INET6 socket has another result");
            }
            if sctp && name(late, false)?.1 != mapped(LOOP4) {
                return Err("a socket bound by a sockaddr_in has another name");
            }
            let inet = open(At::Inet(LOOP4), which)?;
            if bind_at(inet, At::Inet6(LOOP6), 0) != errno(EINVAL, EAFNOSUPPORT) {
                return Err("a sockaddr_in6 for an AF_INET socket has another result");
            }
            sockopt_close(&[own, only, six, four, late, inet]);
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/dual-stack",
    smoke_abi_dual_stack_other_protocols_errnos
);
