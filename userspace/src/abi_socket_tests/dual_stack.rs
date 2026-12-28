// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Related Linux source: net/ipv6/af_inet6.c (inet6_create, __inet6_bind),
// net/ipv4/inet_connection_sock.c (inet_rcv_saddr_equal).
// Linux kernel credits: see LICENSES.md.

//! AF_INET6 sockets that serve IPv4 as well: the ports they share with AF_INET
//! ones and `IPV6_V6ONLY`.

use super::*;
use crate::abi_proc2_tests::read_proc_file;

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
