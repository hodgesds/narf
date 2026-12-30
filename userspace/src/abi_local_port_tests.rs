// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Related Linux source: net/ipv4/inet_connection_sock.c
// (inet_csk_find_open_port), net/ipv4/inet_hashtables.c
// (__inet_hash_connect), net/ipv4/udp.c (udp_lib_get_port),
// net/ipv4/sysctl_net_ipv4.c.
// Linux kernel credits: see LICENSES.md.

//! Linux syscall ABI conformance — the ports the kernel picks for sockets
//! that do not name one, and the sysctls and the option that govern them.

use alloc::string::String;
use alloc::vec::Vec;

use crate::abi_proc2_tests::read_proc_file;
use crate::abi_test_support::*;

const AF_INET: u64 = 2;
const AF_INET6: u64 = 10;
const SOCK_STREAM: u64 = 1;
const SOCK_DGRAM: u64 = 2;
const SOL_SOCKET: u64 = 1;
const SO_REUSEADDR: u64 = 2;
const SO_REUSEPORT: u64 = 15;
const IPPROTO_IP: u64 = 0;
const IP_BIND_ADDRESS_NO_PORT: u64 = 24;
const IP_LOCAL_PORT_RANGE: u64 = 51;
const O_WRONLY: u64 = 1;
const LOOPBACK: u32 = 0x7F00_0001;
const EADDRINUSE: i64 = -98;
const EADDRNOTAVAIL: i64 = -99;

const RANGE: &str = "ip_local_port_range";
const RESERVED: &str = "ip_local_reserved_ports";
const UNPRIVILEGED: &str = "ip_unprivileged_port_start";
const AUTOBIND_REUSE: &str = "ip_autobind_reuse";

fn sysctl_path(key: &str) -> String {
    alloc::format!("/proc/sys/net/ipv4/{key}\0")
}

fn sysctl_read(key: &str) -> Result<String, &'static str> {
    let mut buf = [0u8; 256];
    let n = read_proc_file(sysctl_path(key).as_bytes(), &mut buf)?;
    Ok(String::from_utf8_lossy(&buf[..n]).into_owned())
}

fn sysctl_open(key: &str) -> Result<u64, &'static str> {
    let path = sysctl_path(key);
    match call_open(path.as_ptr() as u64, O_WRONLY) {
        Some(fd) if fd >= 0 => Ok(fd as u64),
        _ => Err("cannot open the sysctl"),
    }
}

/// Write `value` to the sysctl that `fd` has open, and close it.
fn sysctl_write(fd: u64, value: &str) -> Result<(), &'static str> {
    let args = a2(fd, value.as_ptr() as u64, value.len() as u64);
    let written = call(Syscall::Write.raw(), args);
    let _ = call(Syscall::Close.raw(), a0(fd));
    if written != Some(value.len() as i64) {
        return Err("cannot write the sysctl");
    }
    Ok(())
}

/// Run `body` with the sysctl `key` set to `value`, and put the old value
/// back as root, which the task may not be any more after `body`.
fn with_sysctl(
    key: &str,
    value: &str,
    body: impl FnOnce() -> Result<(), &'static str>,
) -> Result<(), &'static str> {
    let before = sysctl_read(key)?;
    let restore = sysctl_open(key)?;
    sysctl_write(sysctl_open(key)?, value)?;
    let result = body();
    // `proc_sys_call_handler` asks who writes, not who has opened the file.
    crate::handlers::__test_set_caps(FAKE_TASK, u64::MAX, u64::MAX);
    crate::handlers::__test_set_all_ids(FAKE_TASK, 0, 0);
    sysctl_write(restore, &before)?;
    result
}

/// A loopback `sockaddr_in` or `sockaddr_in6`.
fn loopback(family: u64, port: u16) -> Vec<u8> {
    let mut addr = alloc::vec![0u8; if family == AF_INET { 16 } else { 28 }];
    addr[0..2].copy_from_slice(&(family as u16).to_ne_bytes());
    addr[2..4].copy_from_slice(&port.to_be_bytes());
    if family == AF_INET {
        addr[4..8].copy_from_slice(&LOOPBACK.to_be_bytes());
    } else {
        addr[23] = 1;
    }
    addr
}

/// The sockets of one test, closed when it ends.
#[derive(Default)]
struct Sockets(Vec<u64>);

impl Drop for Sockets {
    fn drop(&mut self) {
        for fd in self.0.drain(..) {
            let _ = call(Syscall::Close.raw(), a0(fd));
        }
        // Their connections hold no port either.
        narf_net::tcp::tw::__clear();
    }
}

impl Sockets {
    fn open(&mut self, family: u64, kind: u64) -> Result<u64, &'static str> {
        match call(Syscall::SocketOpen.raw(), a2(family, kind, 0)) {
            Some(fd) if fd >= 0 => {
                self.0.push(fd as u64);
                Ok(fd as u64)
            }
            _ => Err("socket() failed"),
        }
    }

    /// A socket bound to loopback and `port`, and the port it has.
    fn bound(&mut self, family: u64, kind: u64, port: u16) -> Result<u16, &'static str> {
        let fd = self.open(family, kind)?;
        if bind(fd, family, port) != Some(0) {
            return Err("bind() failed");
        }
        port_of(fd)
    }

    /// A TCP socket listening on loopback and `port`.
    fn listener(&mut self, family: u64, port: u16) -> Result<(), &'static str> {
        let fd = self.open(family, SOCK_STREAM)?;
        if bind(fd, family, port) != Some(0)
            || call(Syscall::SocketListen.raw(), a1(fd, 16)) != Some(0)
        {
            return Err("cannot listen");
        }
        Ok(())
    }

    /// A TCP socket with the integer option `name` of `level` turned on.
    fn with_option(&mut self, family: u64, level: u64, name: u64) -> Result<u64, &'static str> {
        let fd = self.open(family, SOCK_STREAM)?;
        let on = 1u32.to_ne_bytes();
        let args = a4(fd, level, name, on.as_ptr() as u64, 4);
        match call(Syscall::SocketSetSockOpt.raw(), args) {
            Some(0) => Ok(fd),
            _ => Err("setsockopt() failed"),
        }
    }

    /// Connect a new TCP socket to loopback and `port`: its own port, or the
    /// errno.
    fn connected(&mut self, family: u64, port: u16) -> Result<Result<u16, i64>, &'static str> {
        let fd = self.open(family, SOCK_STREAM)?;
        match connect(fd, family, port) {
            Some(0) => port_of(fd).map(Ok),
            Some(errno) => Ok(Err(errno)),
            None => Err("connect() did not return"),
        }
    }
}

fn bind(fd: u64, family: u64, port: u16) -> Option<i64> {
    let addr = loopback(family, port);
    call(
        Syscall::SocketBind.raw(),
        a2(fd, addr.as_ptr() as u64, addr.len() as u64),
    )
}

fn connect(fd: u64, family: u64, port: u16) -> Option<i64> {
    let to = loopback(family, port);
    let args = a2(fd, to.as_ptr() as u64, to.len() as u64);
    call(Syscall::SocketConnect.raw(), args)
}

/// connect(AF_UNSPEC), which dissolves a connection.
fn disconnect(fd: u64) -> Option<i64> {
    let unspec = [0u8; 16];
    let args = a2(fd, unspec.as_ptr() as u64, unspec.len() as u64);
    call(Syscall::SocketConnect.raw(), args)
}

/// `getsockname`'s port, which both families keep at the same place.
fn port_of(fd: u64) -> Result<u16, &'static str> {
    let mut addr = [0u8; 28];
    let mut len = addr.len() as u32;
    let args = a2(
        fd,
        addr.as_mut_ptr() as u64,
        core::ptr::addr_of_mut!(len) as u64,
    );
    if call(Syscall::SocketGetSockName.raw(), args) != Some(0) {
        return Err("getsockname() failed");
    }
    Ok(u16::from_be_bytes([addr[2], addr[3]]))
}

/// `ip_local_port_range` and `ip_local_reserved_ports` decide what bind() to
/// port 0 gives, for TCP and UDP and both families, and bind() is EADDRINUSE
/// when nothing is left. A port named outright may be a reserved one.
fn smoke_abi_local_port_range_governs_bind() -> TestResult {
    with_setup(|| {
        with_sysctl(RANGE, "43000 43004\n", || {
            with_sysctl(RESERVED, "43002\n", || {
                for (family, kind) in [
                    (AF_INET, SOCK_STREAM),
                    (AF_INET6, SOCK_STREAM),
                    (AF_INET, SOCK_DGRAM),
                    (AF_INET6, SOCK_DGRAM),
                ] {
                    let mut sockets = Sockets::default();
                    let mut ports = Vec::new();
                    // TCP walks the first four of an odd number of ports from
                    // one start and may leave the last one out.
                    let count = if kind == SOCK_DGRAM { 4 } else { 3 };
                    for _ in 0..count {
                        ports.push(sockets.bound(family, kind, 0)?);
                    }
                    ports.sort_unstable();
                    ports.dedup();
                    if ports.len() != count
                        || ports
                            .iter()
                            .any(|p| !(43000..=43004).contains(p) || *p == 43002)
                    {
                        return Err("bind() left ip_local_port_range or took a reserved port");
                    }
                    if kind == SOCK_DGRAM {
                        let fd = sockets.open(family, kind)?;
                        if bind(fd, family, 0) != Some(EADDRINUSE) {
                            return Err("bind() without a free port is not EADDRINUSE");
                        }
                    }
                    if sockets.bound(family, kind, 43002)? != 43002 {
                        return Err("bind() to a reserved port by name failed");
                    }
                }
                Ok(())
            })
        })
    })
}
kernel_test_in!(
    "syscall_abi/local_ports",
    smoke_abi_local_port_range_governs_bind
);

/// bind() and connect() keep to ports of opposite parity while they can, a
/// bound port is never given to a connection, and one port serves
/// connections to different destinations.
fn smoke_abi_local_ports_split_between_bind_and_connect() -> TestResult {
    with_setup(|| {
        with_sysctl(RANGE, "43010 43013\n", || {
            for family in [AF_INET, AF_INET6] {
                let mut sockets = Sockets::default();
                sockets.listener(family, 43020)?;
                sockets.listener(family, 43021)?;
                let bound = [
                    sockets.bound(family, SOCK_STREAM, 0)?,
                    sockets.bound(family, SOCK_STREAM, 0)?,
                ];
                if bound.iter().any(|p| p % 2 == 0) {
                    return Err("bind() did not take the odd ports first");
                }
                for port in [43020, 43021] {
                    let mut given = [
                        sockets.connected(family, port)?,
                        sockets.connected(family, port)?,
                    ];
                    given.sort_unstable();
                    if given != [Ok(43010), Ok(43012)] {
                        return Err("connect() did not take the even ports, once each");
                    }
                    if sockets.connected(family, port)? != Err(EADDRNOTAVAIL) {
                        return Err("connect() without a free port is not EADDRNOTAVAIL");
                    }
                }
            }
            Ok(())
        })
    })
}
kernel_test_in!(
    "syscall_abi/local_ports",
    smoke_abi_local_ports_split_between_bind_and_connect
);

/// `inet_sk_get_local_port_range`: IP_LOCAL_PORT_RANGE narrows the ports of
/// one socket.
fn smoke_abi_local_port_range_of_one_socket() -> TestResult {
    with_setup(|| {
        with_sysctl(RANGE, "43030 43039\n", || {
            for (family, kind) in [
                (AF_INET, SOCK_STREAM),
                (AF_INET6, SOCK_STREAM),
                (AF_INET, SOCK_DGRAM),
                (AF_INET6, SOCK_DGRAM),
            ] {
                let mut sockets = Sockets::default();
                for want in [Some(0), Some(EADDRINUSE)] {
                    let fd = sockets.open(family, kind)?;
                    let range = (43034u32 | (43034 << 16)).to_ne_bytes();
                    let args = a4(
                        fd,
                        IPPROTO_IP,
                        IP_LOCAL_PORT_RANGE,
                        range.as_ptr() as u64,
                        4,
                    );
                    if call(Syscall::SocketSetSockOpt.raw(), args) != Some(0) {
                        return Err("setsockopt(IP_LOCAL_PORT_RANGE) failed");
                    }
                    if bind(fd, family, 0) != want {
                        return Err("bind() did not keep to the socket's one port");
                    }
                    if want == Some(0) && port_of(fd)? != 43034 {
                        return Err("bind() gave a port outside the socket's range");
                    }
                }
            }
            Ok(())
        })
    })
}
kernel_test_in!(
    "syscall_abi/local_ports",
    smoke_abi_local_port_range_of_one_socket
);

/// `udp_lib_lport_inuse`: SO_REUSEADDR and SO_REUSEPORT share a UDP port that
/// both sockets name. One that names none gets a port that no socket on its
/// address has.
fn smoke_abi_automatic_udp_port_is_nobody_elses() -> TestResult {
    const PORT: u16 = 43_034;
    with_setup(|| {
        with_sysctl(RANGE, "43030 43039\n", || {
            for family in [AF_INET, AF_INET6] {
                for option in [SO_REUSEADDR, SO_REUSEPORT] {
                    let mut sockets = Sockets::default();
                    let mut open = |last: u16| -> Result<u64, &'static str> {
                        let fd = sockets.open(family, SOCK_DGRAM)?;
                        let range = (u32::from(PORT) | (u32::from(last) << 16)).to_ne_bytes();
                        let on = 1i32.to_ne_bytes();
                        for (level, name, value) in [
                            (SOL_SOCKET, option, &on),
                            (IPPROTO_IP, IP_LOCAL_PORT_RANGE, &range),
                        ] {
                            let args = a4(fd, level, name, value.as_ptr() as u64, 4);
                            if call(Syscall::SocketSetSockOpt.raw(), args) != Some(0) {
                                return Err("setsockopt failed");
                            }
                        }
                        Ok(fd)
                    };
                    let (holder, sharer) = (open(PORT)?, open(PORT)?);
                    let (refused, next) = (open(PORT)?, open(PORT + 1)?);
                    if bind(holder, family, PORT) != Some(0)
                        || bind(sharer, family, PORT) != Some(0)
                    {
                        return Err("the option does not share a port that both name");
                    }
                    if bind(refused, family, 0) != Some(EADDRINUSE) {
                        return Err("bind() gave a port that another socket has");
                    }
                    if bind(next, family, 0) != Some(0) || port_of(next)? != PORT + 1 {
                        return Err("bind() did not give the one port that is free");
                    }
                }
            }
            Ok(())
        })
    })
}
kernel_test_in!(
    "syscall_abi/local_ports",
    smoke_abi_automatic_udp_port_is_nobody_elses
);

/// `inet_port_requires_bind_service`: ports from `ip_unprivileged_port_start`
/// on need no capability.
fn smoke_abi_unprivileged_port_start_governs_bind() -> TestResult {
    with_setup(|| {
        with_sysctl(UNPRIVILEGED, "80\n", || {
            drop_to_unprivileged_uid()?;
            for (family, kind) in [
                (AF_INET, SOCK_STREAM),
                (AF_INET6, SOCK_STREAM),
                (AF_INET, SOCK_DGRAM),
                (AF_INET6, SOCK_DGRAM),
            ] {
                let mut sockets = Sockets::default();
                let fd = sockets.open(family, kind)?;
                if bind(fd, family, 79) != Some(EACCES) {
                    return Err("a privileged port is not EACCES");
                }
                if bind(fd, family, 80) != Some(0) {
                    return Err("an unprivileged port was refused");
                }
            }
            Ok(())
        })
    })
}
kernel_test_in!(
    "syscall_abi/local_ports",
    smoke_abi_unprivileged_port_start_governs_bind
);

/// The sysctls belong to the network namespace of the task that reads or
/// writes them, and sockets of that namespace go by them.
#[cfg(feature = "container")]
fn smoke_abi_local_port_range_is_per_namespace() -> TestResult {
    const CLONE_NEWNET: u64 = 0x4000_0000;
    with_setup(|| {
        let outer = narf_net::local_ports::range(0);
        if call(Syscall::Unshare.raw(), a0(CLONE_NEWNET)) != Some(0) {
            return Err("unshare(CLONE_NEWNET) failed");
        }
        if sysctl_read(RANGE)? != "32768\t60999\n" {
            return Err("a new namespace does not start with the default range");
        }
        sysctl_write(sysctl_open(RANGE)?, "43050 43050\n")?;
        if narf_net::local_ports::range(0) != outer {
            return Err("the write reached another namespace");
        }
        let mut sockets = Sockets::default();
        let mut any = [0u8; 16];
        any[0..2].copy_from_slice(&(AF_INET as u16).to_ne_bytes());
        for kind in [SOCK_STREAM, SOCK_DGRAM] {
            let fd = sockets.open(AF_INET, kind)?;
            let args = a2(fd, any.as_ptr() as u64, any.len() as u64);
            if call(Syscall::SocketBind.raw(), args) != Some(0) || port_of(fd)? != 43050 {
                return Err("sockets do not go by the range of their namespace");
            }
        }
        Ok(())
    })
}
#[cfg(feature = "container")]
kernel_test_in!(
    "syscall_abi/local_ports",
    smoke_abi_local_port_range_is_per_namespace
);

/// `tcp_disconnect`: a socket keeps the port it was bound to by name when its
/// connection ends, and gives back one that the kernel chose.
fn smoke_abi_tcp_keeps_a_named_port_after_its_connection() -> TestResult {
    with_setup(|| {
        for family in [AF_INET, AF_INET6] {
            let mut sockets = Sockets::default();
            sockets.listener(family, 43060)?;
            let named = sockets.open(family, SOCK_STREAM)?;
            if bind(named, family, 43061) != Some(0) {
                return Err("bind() failed");
            }
            for _ in 0..2 {
                if connect(named, family, 43060) != Some(0) || port_of(named)? != 43061 {
                    return Err("connect() did not keep the bound port");
                }
                if disconnect(named) != Some(0) || port_of(named)? != 43061 {
                    return Err("the bound port was gone with the connection");
                }
            }
            if bind(named, family, 43062) != Some(EINVAL) {
                return Err("a socket that is still bound was bound again");
            }
            let other = sockets.open(family, SOCK_STREAM)?;
            if bind(other, family, 43061) != Some(EADDRINUSE) {
                return Err("the port of a disconnected socket was given away");
            }
            if bind(other, family, 0) != Some(0) || connect(other, family, 43060) != Some(0) {
                return Err("cannot connect from a port the kernel chose");
            }
            let chosen = port_of(other)?;
            if disconnect(other) != Some(0) || port_of(other)? != 0 {
                return Err("a port the kernel chose outlived the connection");
            }
            if sockets.bound(family, SOCK_STREAM, chosen)? != chosen {
                return Err("the port was not given back");
            }
            if connect(other, family, 43060) != Some(0) {
                return Err("a disconnected socket does not connect again");
            }
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/local_ports",
    smoke_abi_tcp_keeps_a_named_port_after_its_connection
);

/// IP_BIND_ADDRESS_NO_PORT (`__inet_bind`): bind() to port 0 takes no port,
/// connect() then chooses as for an unbound socket, and listen() takes one.
fn smoke_abi_tcp_bind_address_no_port() -> TestResult {
    with_setup(|| {
        with_sysctl(RANGE, "43070 43073\n", || {
            for family in [AF_INET, AF_INET6] {
                let mut sockets = Sockets::default();
                sockets.listener(family, 43080)?;
                let mut unbound =
                    || sockets.with_option(family, IPPROTO_IP, IP_BIND_ADDRESS_NO_PORT);
                let (client, server) = (unbound()?, unbound()?);
                for fd in [client, server] {
                    if bind(fd, family, 0) != Some(0) || port_of(fd)? != 0 {
                        return Err("bind() took a port");
                    }
                }
                if connect(client, family, 43080) != Some(0)
                    || !matches!(port_of(client)?, 43070 | 43072)
                {
                    return Err("connect() did not choose the port");
                }
                if call(Syscall::SocketListen.raw(), a1(server, 1)) != Some(0)
                    || !matches!(port_of(server)?, 43071 | 43073)
                {
                    return Err("listen() did not choose the port");
                }
            }
            Ok(())
        })
    })
}
kernel_test_in!(
    "syscall_abi/local_ports",
    smoke_abi_tcp_bind_address_no_port
);

/// `ip_autobind_reuse`: when no port is left, bind() to port 0 may share one
/// among sockets with SO_REUSEADDR that do not listen.
fn smoke_abi_autobind_reuse_shares_the_last_port() -> TestResult {
    with_setup(|| {
        with_sysctl(RANGE, "43085 43085\n", || {
            for family in [AF_INET, AF_INET6] {
                let mut sockets = Sockets::default();
                let mut reusing = || sockets.with_option(family, SOL_SOCKET, SO_REUSEADDR);
                let (first, second) = (reusing()?, reusing()?);
                if bind(first, family, 0) != Some(0) || bind(second, family, 0) != Some(EADDRINUSE)
                {
                    return Err("bind() to port 0 shared a port by default");
                }
                with_sysctl(AUTOBIND_REUSE, "1\n", || {
                    if bind(second, family, 0) != Some(0) || port_of(second)? != 43085 {
                        return Err("ip_autobind_reuse does not let the port be shared");
                    }
                    Ok(())
                })?;
            }
            Ok(())
        })
    })
}
kernel_test_in!(
    "syscall_abi/local_ports",
    smoke_abi_autobind_reuse_shares_the_last_port
);

/// `inet_bind_conflict`: SO_REUSEPORT shares a TCP port among sockets of one
/// user, and SO_REUSEADDR while none of them listens.
fn smoke_abi_tcp_ports_are_shared_as_the_options_say() -> TestResult {
    with_setup(|| {
        let mut sockets = Sockets::default();
        for (family, port) in [(AF_INET, 43090), (AF_INET6, 43091)] {
            for _ in 0..2 {
                let fd = sockets.with_option(family, SOL_SOCKET, SO_REUSEPORT)?;
                if bind(fd, family, port) != Some(0) {
                    return Err("SO_REUSEPORT does not share a port of one user");
                }
            }
            let mut reusing = || sockets.with_option(family, SOL_SOCKET, SO_REUSEADDR);
            let (first, second, third) = (reusing()?, reusing()?, reusing()?);
            if bind(first, family, port + 5) != Some(0) || bind(second, family, port + 5) != Some(0)
            {
                return Err("SO_REUSEADDR does not share a port that nobody listens on");
            }
            if call(Syscall::SocketListen.raw(), a1(first, 1)) != Some(0)
                || bind(third, family, port + 5) != Some(EADDRINUSE)
            {
                return Err("SO_REUSEADDR shares the port of a listening socket");
            }
        }
        drop_to_unprivileged_uid()?;
        for (family, port) in [(AF_INET, 43090), (AF_INET6, 43091)] {
            let fd = sockets.with_option(family, SOL_SOCKET, SO_REUSEPORT)?;
            if bind(fd, family, port) != Some(EADDRINUSE) {
                return Err("SO_REUSEPORT shares a port with another user");
            }
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/local_ports",
    smoke_abi_tcp_ports_are_shared_as_the_options_say
);

/// `__inet_bind`: a port below `ip_unprivileged_port_start` needs
/// CAP_NET_BIND_SERVICE over the socket's network namespace, not over the
/// host.
#[cfg(feature = "container")]
fn smoke_abi_privileged_ports_belong_to_the_namespaces_root() -> TestResult {
    const CLONE_NEWUSER: u64 = 0x1000_0000;
    const CLONE_NEWNET: u64 = 0x4000_0000;
    const PORT: u16 = 80;
    // One in any namespace, whose `lo` may be down.
    let bind_any = |sockets: &mut Sockets, family, kind| -> Result<Option<i64>, &'static str> {
        let fd = sockets.open(family, kind)?;
        let mut addr = loopback(family, PORT);
        let end = addr.len().min(24);
        addr[4..end].fill(0);
        let args = a2(fd, addr.as_ptr() as u64, addr.len() as u64);
        Ok(call(Syscall::SocketBind.raw(), args))
    };
    const KINDS: [(u64, u64); 4] = [
        (AF_INET, SOCK_STREAM),
        (AF_INET6, SOCK_STREAM),
        (AF_INET, SOCK_DGRAM),
        (AF_INET6, SOCK_DGRAM),
    ];
    with_setup(|| {
        if call(Syscall::Unshare.raw(), a0(CLONE_NEWUSER)) != Some(0) {
            return Err("unshare(CLONE_NEWUSER) failed");
        }
        for (family, kind) in KINDS {
            if bind_any(&mut Sockets::default(), family, kind)? != Some(EACCES) {
                return Err("a user namespace's root took a privileged port of the host");
            }
        }
        if call(Syscall::Unshare.raw(), a0(CLONE_NEWNET)) != Some(0) {
            return Err("unshare(CLONE_NEWNET) failed");
        }
        for (family, kind) in KINDS {
            if bind_any(&mut Sockets::default(), family, kind)? != Some(0) {
                return Err("the namespace's root was refused a privileged port");
            }
        }
        Ok(())
    })
}
#[cfg(feature = "container")]
kernel_test_in!(
    "syscall_abi/local_ports",
    smoke_abi_privileged_ports_belong_to_the_namespaces_root
);

/// `inet_bind_bucket`: a port is held for as long as a connection has it. The
/// ones a closed listener has accepted and one in TIME-WAIT keep bind() off,
/// unless both sides set SO_REUSEADDR.
fn smoke_abi_tcp_connections_hold_their_port() -> TestResult {
    use narf_net::tcp::core as tcp_core;
    use narf_net::tcp::port_users::PortSharing;
    use narf_net::tcp::state_machine::TcpState;
    use narf_net::tcp::tw;
    with_setup(|| {
        for (family, port) in [(AF_INET, 43100), (AF_INET6, 43101)] {
            let mut sockets = Sockets::default();
            let server = sockets.with_option(family, SOL_SOCKET, SO_REUSEADDR)?;
            if bind(server, family, port) != Some(0)
                || call(Syscall::SocketListen.raw(), a1(server, 1)) != Some(0)
            {
                return Err("cannot listen");
            }
            if sockets.connected(family, port)?.is_err() {
                return Err("connect() failed");
            }
            let accepted = match call(Syscall::SocketAccept.raw(), a2(server, 0, 0)) {
                Some(fd) if fd >= 0 => fd as u64,
                _ => return Err("accept() failed"),
            };
            if call(Syscall::Close.raw(), a0(server)) != Some(0) {
                return Err("close() failed");
            }
            sockets.0.retain(|fd| *fd != server);
            let plain = sockets.open(family, SOCK_STREAM)?;
            let reusing = sockets.with_option(family, SOL_SOCKET, SO_REUSEADDR)?;
            let while_connected = [bind(plain, family, port), bind(reusing, family, port)];
            let _ = call(Syscall::Close.raw(), a0(accepted));
            if while_connected != [Some(EADDRINUSE), Some(0)] {
                return Err("an accepted connection does not hold the listener's port");
            }
        }

        let peer = [192, 0, 2, 1];
        let id = tcp_core::__install_test_tcb(
            LOOPBACK.to_be_bytes(),
            43102,
            peer,
            80,
            TcpState::Established,
        );
        let result = (|| -> Result<(), &'static str> {
            let mut sockets = Sockets::default();
            let fd = sockets.with_option(AF_INET, SOL_SOCKET, SO_REUSEADDR)?;
            if bind(fd, AF_INET, 43102) != Some(EADDRINUSE) {
                return Err("bind() did not see a connection of the TCP stack");
            }
            let sharing = PortSharing {
                reuseaddr: true,
                ..PortSharing::default()
            };
            if tcp_core::set_port_sharing(id, sharing).is_err()
                || bind(fd, AF_INET, 43102) != Some(0)
            {
                return Err("SO_REUSEADDR does not share the port of a connection");
            }
            // SO_REUSEPORT needs one uid, but in TIME-WAIT nobody has it any more.
            let sharing = PortSharing {
                reuseport: true,
                uid: 12345,
                ..PortSharing::default()
            };
            let _ = tcp_core::set_port_sharing(id, sharing);
            drop(core::mem::take(&mut sockets));
            for (expected, waits) in [(EADDRINUSE, false), (0, true)] {
                if waits {
                    tw::__start(id);
                    let _ = tcp_core::close(id);
                    let plain = sockets.open(AF_INET, SOCK_STREAM)?;
                    if bind(plain, AF_INET, 43102) != Some(EADDRINUSE) {
                        return Err("bind() did not see a connection in TIME-WAIT");
                    }
                }
                let fd = sockets.with_option(AF_INET, SOL_SOCKET, SO_REUSEPORT)?;
                if bind(fd, AF_INET, 43102) != Some(expected) {
                    return Err("SO_REUSEPORT with another uid's connection went wrong");
                }
            }
            Ok(())
        })();
        tcp_core::remove_tcb(id);
        tw::__end(id);
        result?;
        let mut sockets = Sockets::default();
        if sockets.bound(AF_INET, SOCK_STREAM, 43102)? != 43102 {
            return Err("a connection that is gone holds its port");
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/local_ports",
    smoke_abi_tcp_connections_hold_their_port
);

/// `inet_csk_find_open_port`: bind() to port 0 gives no port that a connection
/// has, to `[::]` also none of an IPv4 connection.
fn smoke_abi_bind_to_port_0_passes_over_connections() -> TestResult {
    use narf_net::tcp::core as tcp_core;
    use narf_net::tcp::state_machine::TcpState;
    with_setup(|| {
        with_sysctl(RANGE, "43110 43111\n", || {
            // The port that the walk comes to first.
            let id = tcp_core::__install_test_tcb(
                LOOPBACK.to_be_bytes(),
                43111,
                [192, 0, 2, 1],
                80,
                TcpState::Established,
            );
            let mut any = loopback(AF_INET6, 0);
            any[23] = 0;
            let result = [(AF_INET, loopback(AF_INET, 0)), (AF_INET6, any)]
                .into_iter()
                .try_for_each(|(family, addr)| {
                    let mut sockets = Sockets::default();
                    let fd = sockets.open(family, SOCK_STREAM)?;
                    let args = a2(fd, addr.as_ptr() as u64, addr.len() as u64);
                    if call(Syscall::SocketBind.raw(), args) != Some(0) || port_of(fd)? != 43110 {
                        return Err("bind() to port 0 gave the port of a connection");
                    }
                    Ok(())
                });
            tcp_core::remove_tcb(id);
            result
        })
    })
}
kernel_test_in!(
    "syscall_abi/local_ports",
    smoke_abi_bind_to_port_0_passes_over_connections
);

/// `inet_csk_listen_start` asks for the port as bind() does: a socket that
/// stopped listening may not start again while a connection it accepted is open,
/// unless both have SO_REUSEADDR, which the connection has from it.
fn smoke_abi_listen_again_asks_for_the_port() -> TestResult {
    const SHUT_RDWR: u64 = 2;
    with_setup(|| {
        for (family, port) in [(AF_INET, 43112), (AF_INET6, 43114)] {
            for (reuseaddr, port, expected) in [(false, port, EADDRINUSE), (true, port + 1, 0)] {
                let mut sockets = Sockets::default();
                let server = if reuseaddr {
                    sockets.with_option(family, SOL_SOCKET, SO_REUSEADDR)?
                } else {
                    sockets.open(family, SOCK_STREAM)?
                };
                let listen = || call(Syscall::SocketListen.raw(), a1(server, 1));
                if bind(server, family, port) != Some(0) || listen() != Some(0) {
                    return Err("cannot listen");
                }
                if sockets.connected(family, port)?.is_err() {
                    return Err("connect() failed");
                }
                match call(Syscall::SocketAccept.raw(), a2(server, 0, 0)) {
                    Some(fd) if fd >= 0 => sockets.0.push(fd as u64),
                    _ => return Err("accept() failed"),
                }
                if call(Syscall::SocketShutdown.raw(), a1(server, SHUT_RDWR)) != Some(0) {
                    return Err("shutdown() of a listener failed");
                }
                if listen() != Some(expected) {
                    return Err("listen() did not ask for the port like bind()");
                }
            }
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/local_ports",
    smoke_abi_listen_again_asks_for_the_port
);

/// `inet_csk_listen_start`: of the sockets that share a port by SO_REUSEADDR
/// one may listen.
fn smoke_abi_one_of_the_sharing_sockets_may_listen() -> TestResult {
    with_setup(|| {
        for (family, port) in [(AF_INET, 43105), (AF_INET6, 43106)] {
            let mut sockets = Sockets::default();
            let mut reusing = || sockets.with_option(family, SOL_SOCKET, SO_REUSEADDR);
            let (first, second) = (reusing()?, reusing()?);
            if bind(first, family, port) != Some(0) || bind(second, family, port) != Some(0) {
                return Err("SO_REUSEADDR does not share a port");
            }
            let listen = |fd| call(Syscall::SocketListen.raw(), a1(fd, 1));
            if listen(first) != Some(0) || listen(second) != Some(EADDRINUSE) {
                return Err("two sockets listen on one port");
            }
            if listen(first) != Some(0) {
                return Err("a listening socket may not set its backlog again");
            }
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/local_ports",
    smoke_abi_one_of_the_sharing_sockets_may_listen
);
