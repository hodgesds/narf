// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Related Linux source: net/ipv6/af_inet6.c (inet6_create, inet6_getname),
// net/ipv6/ipv6_sockglue.c (IPV6_V6ONLY), net/ipv4/inet_hashtables.c
// (compute_score).
// Linux kernel credits: see LICENSES.md.

//! A listener on `::` takes IPv4 connections exactly as `IPV6_V6ONLY` and
//! `net.ipv6.bindv6only` say.

use super::*;

/// A listener on `::` and `port` of a socket that was made while `bindv6only` was
/// `sysctl`, and was then given `option`, if there is one.
fn listener_by(sysctl: bool, option: Option<i32>, port: u16) -> Result<u64, &'static str> {
    // No connection of the listener before it holds the port.
    narf_net::tcp::tw::__clear();
    write_bindv6only(if sysctl { "1" } else { "0" })?;
    let socket = sockopt_socket(AF_INET6, SOCK_STREAM | SOCK_NONBLOCK);
    write_bindv6only("0")?;
    let fd = socket?;
    if let Some(value) = option {
        if set_v6only(fd, value)? != 0 {
            return Err("IPV6_V6ONLY could not be set before the bind");
        }
    }
    if v6only(fd)? != option.unwrap_or(i32::from(sysctl)) {
        return Err("IPV6_V6ONLY is not what was set");
    }
    if bind_at(fd, At::Inet6(ANY6), port) != Some(0)
        || call(Syscall::SocketListen.raw(), a1(fd, 8)) != Some(0)
    {
        return Err("no listener on ::");
    }
    Ok(fd)
}

/// A connection to `to` that `listener` accepts, with the names that every one of
/// the calls gives: accept, getsockname and getpeername.
fn connected(listener: u64, to: At, ip: [u8; 16], port: u16) -> Result<(), &'static str> {
    let client = socket_for(to, SOCK_STREAM)?;
    if connect_at(client, to, port) != Some(0) {
        return Err("the listener on :: refused a connection");
    }
    let (conn, from) = accept(listener)?;
    let own = name(client, false)?;
    let peer = (AF_INET6, ip, own.2);
    if own.1 != ip || from != peer || name(conn, true)? != peer {
        return Err("accept or getpeername names another peer");
    }
    if name(conn, false)? != (AF_INET6, ip, port) || name(client, true)? != (own.0, ip, port) {
        return Err("getsockname, or getpeername of the client, names another address");
    }
    if v6only(conn)? != v6only(listener)? {
        return Err("the accepted socket does not have IPV6_V6ONLY of its listener");
    }
    sockopt_close(&[client, conn]);
    Ok(())
}

/// `inet_csk_listen_start`, `compute_score`: with `IPV6_V6ONLY` 0 a listener on
/// `::` takes IPv4 connections, from AF_INET sockets and to v4-mapped addresses,
/// and with 1 only IPv6 ones. It is set by the option, or else it is what
/// `net.ipv6.bindv6only` was when the socket was made; from the bind on it stays.
fn listener_takes_ipv4_by_v6only() -> Result<(), &'static str> {
    const PORT: u16 = 46_240;
    const SYN: u8 = 2;
    const RST: u8 = 4;
    const ACK: u8 = 16;
    for (at, (sysctl, option, only)) in [
        (false, None, false),
        (false, Some(1), true),
        (true, None, true),
        (true, Some(0), false),
    ]
    .into_iter()
    .enumerate()
    {
        let port = PORT + at as u16;
        let listener = listener_by(sysctl, option, port)?;
        // `do_ipv6_setsockopt`: `inet->inet_num` is set.
        for value in [0, 1] {
            if set_v6only(listener, value)? != EINVAL {
                return Err("IPV6_V6ONLY can be changed after the bind");
            }
        }
        connected(listener, At::Inet6(LOOP6), LOOP6, port)?;
        for to in [At::Inet(LOOP4), At::Inet6(mapped(LOOP4))] {
            if !only {
                connected(listener, to, mapped(LOOP4), port)?;
                continue;
            }
            let client = socket_for(to, SOCK_STREAM)?;
            if connect_at(client, to, port) != Some(ECONNREFUSED) {
                return Err("an IPv6-only listener took an IPv4 connection");
            }
            sockopt_close(&[client]);
        }
        // The same for a peer on the network.
        let _ = sent(6);
        segment((701, port), 100, 0, SYN);
        let answers = sent(6);
        let expected = if only { RST | ACK } else { SYN | ACK };
        if !matches!(answers.as_slice(), [answer] if answer[13] == expected) {
            return Err("the SYN of another host did not get the answer of IPV6_V6ONLY");
        }
        segment((701, port), 101, 0, RST);
        sockopt_close(&[listener]);
        let _ = sent(6);
    }
    Ok(())
}
fn smoke_abi_dual_stack_listener_takes_ipv4_by_v6only() -> TestResult {
    with_nic(listener_takes_ipv4_by_v6only)
}
kernel_test_in!(
    "syscall_abi/dual-stack",
    smoke_abi_dual_stack_listener_takes_ipv4_by_v6only
);

/// `proc_dou8vec_minmax`: `bindv6only` is a number of 8 bits, of which every one but
/// 0 counts, and what is none is `EINVAL`.
fn smoke_abi_dual_stack_bindv6only_values() -> TestResult {
    with_setup(|| {
        for value in ["256", "-1", "x"] {
            if write_bindv6only(value).is_ok() {
                return Err("bindv6only took what is no number of 8 bits");
            }
        }
        write_bindv6only("255")?;
        let socket = sockopt_socket(AF_INET6, SOCK_STREAM);
        write_bindv6only("0")?;
        if v6only(socket?)? != 1 {
            return Err("a bindv6only of 255 did not count");
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/dual-stack",
    smoke_abi_dual_stack_bindv6only_values
);

/// `net->ipv6.sysctl.bindv6only`: each network namespace has its own, and a new one
/// starts with 0.
#[cfg(feature = "container")]
fn smoke_abi_dual_stack_bindv6only_is_per_namespace() -> TestResult {
    use narf_net::ip_sysctl::{get, Key};
    with_setup(|| {
        const CLONE_NEWNET: u64 = 0x4000_0000;
        let shown = || {
            let mut text = [0u8; 8];
            read_proc_file(BINDV6ONLY, &mut text).map(|_| text[0])
        };
        // Of a socket that begins now.
        let begins = |value: i32| -> Result<bool, &'static str> {
            let mut right = true;
            for kind in KINDS {
                right &= v6only(sockopt_socket(AF_INET6, kind)?)? == value;
            }
            Ok(right)
        };
        write_bindv6only("1")?;
        let entered = call(Syscall::Unshare.raw(), a0(CLONE_NEWNET));
        let result = (|| {
            if entered != Some(0) {
                return Err("unshare(CLONE_NEWNET) failed");
            }
            if shown()? != b'0' || !begins(0)? {
                return Err("a new namespace does not start with a bindv6only of 0");
            }
            narf_net::ip_sysctl::store(0, Key::BindV6Only, "0").map_err(|_| "store failed")?;
            write_bindv6only("1")?;
            if get(0, Key::BindV6Only) != 0 {
                return Err("the write reached the initial namespace");
            }
            if shown()? != b'1' || !begins(1)? {
                return Err("the namespace's own value does not count");
            }
            Ok(())
        })();
        let _ = narf_net::ip_sysctl::store(0, Key::BindV6Only, "0");
        result
    })
}
#[cfg(feature = "container")]
kernel_test_in!(
    "syscall_abi/dual-stack",
    smoke_abi_dual_stack_bindv6only_is_per_namespace
);

/// How many connections wait for accept(2) at `listener`: its `tcpi_unacked`.
fn waiting(listener: u64) -> Result<u32, &'static str> {
    const TCP_INFO: u64 = 11;
    let mut info = [0u8; 28];
    match sockopt_get(listener, IPPROTO_TCP, TCP_INFO, &mut info)? {
        (0, 28) => Ok(u32::from_ne_bytes([info[24], info[25], info[26], info[27]])),
        _ => Err("TCP_INFO of a listener failed"),
    }
}

/// `sk_acceptq_is_full`: the backlog of a listener is for the connections of another
/// host and those within the host together, whichever comes first.
fn one_backlog_for_all() -> Result<(), &'static str> {
    const PORT: u16 = 46_370;
    const SYN: u8 = 2;
    const RST: u8 = 4;
    const ACK: u8 = 16;
    const EINPROGRESS: i64 = -115;
    for (port, at) in [(PORT, At::Inet([0; 4])), (PORT + 1, At::Inet6(ANY6))] {
        let listener = bound(at, SOCK_STREAM, port)?;
        // One more than the backlog may wait.
        if call(Syscall::SocketListen.raw(), a1(listener, 1)) != Some(0) {
            return Err("listen failed");
        }
        let _ = sent(6);
        segment((710, port), 100, 0, SYN);
        let answers = sent(6);
        let [answer] = answers.as_slice() else {
            return Err("a SYN was not answered once");
        };
        let iss = u32::from_be_bytes([answer[4], answer[5], answer[6], answer[7]]);
        segment((710, port), 101, iss.wrapping_add(1), ACK);
        let mut clients = [
            socket_for(At::Inet(LOOP4), SOCK_STREAM)?,
            socket_for(At::Inet(LOOP4), SOCK_STREAM)?,
        ];
        let connect = |client: u64| connect_at(client, At::Inet(LOOP4), port);
        if waiting(listener)? != 1 || connect(clients[0]) != Some(0) || waiting(listener)? != 2 {
            return Err("a listener does not count both kinds of connections");
        }
        if connect(clients[1]) != Some(EINPROGRESS) {
            return Err("a connection within the host passed the backlog");
        }
        // Its SYN would be sent again.
        sockopt_close(&clients[1..]);
        clients[1] = socket_for(At::Inet(LOOP4), SOCK_STREAM)?;
        segment((711, port), 100, 0, SYN);
        if !sent(6).is_empty() {
            return Err("a connection of another host passed the backlog");
        }
        let (first, _) = accept(listener)?;
        if waiting(listener)? != 1 || connect(clients[1]) != Some(0) || waiting(listener)? != 2 {
            return Err("accept did not make room for another connection");
        }
        let ((second, _), (third, _)) = (accept(listener)?, accept(listener)?);
        if waiting(listener)? != 0 {
            return Err("a connection that was accepted still counts");
        }
        segment((710, port), 101, 0, RST);
        sockopt_close(&clients);
        sockopt_close(&[first, second, third, listener]);
        let _ = sent(6);
    }
    Ok(())
}
fn smoke_abi_dual_stack_one_backlog_for_all() -> TestResult {
    with_nic(one_backlog_for_all)
}
kernel_test_in!(
    "syscall_abi/dual-stack",
    smoke_abi_dual_stack_one_backlog_for_all
);
