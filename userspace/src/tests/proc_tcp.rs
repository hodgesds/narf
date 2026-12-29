// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Steam identifies its webhelper by joining /proc/net/tcp with sockfs inodes.
//! Exercise the production procfs hooks, including connections that use rings.

use alloc::{string::String, sync::Arc, vec::Vec};
use narf_filesystem::procfs::{net, poll_once, ProcFs};
use narf_filesystem::{FileOps, FsInstance};
use narf_kernel_test::{kernel_test_in, TestResult};

use crate::socket::{
    make_sockaddr_in, make_sockaddr_in6, SockAddr, SocketFile, SocketOp, SocketOpResult, AF_INET,
    AF_INET6, SOCK_STREAM,
};

struct Socket(Arc<SocketFile>);

impl Socket {
    fn new(family: u16) -> Self {
        Self(SocketFile::new(family, SOCK_STREAM))
    }
}

impl Drop for Socket {
    fn drop(&mut self) {
        self.0.unregister();
    }
}

fn address(family: u16, wildcard: bool, port: u16) -> SockAddr {
    if family == AF_INET {
        make_sockaddr_in(if wildcard { 0 } else { 0x7f00_0001 }, port)
    } else {
        let mut ip = [0; 16];
        if !wildcard {
            ip[15] = 1;
        }
        make_sockaddr_in6(ip, port)
    }
}

fn ok(result: SocketOpResult) -> Result<(), &'static str> {
    match result {
        SocketOpResult::Ok(_) => Ok(()),
        _ => Err("socket operation failed"),
    }
}

fn listen(socket: &Socket, family: u16, wildcard: bool) -> Result<SockAddr, &'static str> {
    ok(socket.0.dispatch_op(SocketOp::Bind {
        addr: address(family, wildcard, 0),
    }))?;
    ok(socket.0.dispatch_op(SocketOp::Listen { backlog: 4 }))?;
    let bound = socket.0.local_addr().ok_or("missing local address")?;
    // SockAddr::body begins with the network-order port, after sa_family.
    let port = u16::from_be_bytes([bound.body[0], bound.body[1]]);
    Ok(address(family, false, port))
}

fn accept(listener: &Socket) -> Result<Socket, &'static str> {
    match listener.0.dispatch_op(SocketOp::Accept) {
        SocketOpResult::Accepted { socket, .. } => Ok(Socket(socket)),
        _ => Err("accept failed"),
    }
}

fn table(name: &str) -> Result<String, &'static str> {
    net::register_all();
    let file = ProcFs
        .root()
        .lookup_dir("net")
        .and_then(|dir| dir.lookup(name))
        .ok_or("missing proc net table")?;
    let mut bytes = Vec::new();
    loop {
        let mut chunk = [0; 512];
        let n = match poll_once(file.read(bytes.len() as u64, &mut chunk)) {
            Some(Ok(n)) => n,
            _ => return Err("proc net table read failed"),
        };
        if n == 0 {
            break;
        }
        bytes.extend_from_slice(&chunk[..n]);
        if bytes.len() > 256 * 1024 {
            return Err("proc net table did not terminate");
        }
    }
    String::from_utf8(bytes).map_err(|_| "invalid proc net text")
}

fn row(text: &str, inode: u64) -> Result<Vec<&str>, &'static str> {
    let mut rows = text.lines().skip(1).filter_map(|line| {
        let fields: Vec<_> = line.split_whitespace().collect();
        (fields.get(9).and_then(|s| s.parse::<u64>().ok()) == Some(inode)).then_some(fields)
    });
    let result = rows
        .next()
        .ok_or("live socket inode missing from TCP table")?;
    if rows.next().is_some() {
        return Err("socket duplicated between ring and stack snapshots");
    }
    Ok(result)
}

fn identity_case(family: u16, wildcard: bool) -> Result<(), &'static str> {
    let name = if family == AF_INET { "tcp" } else { "tcp6" };
    let listener = Socket::new(family);
    let client = Socket::new(family);
    let destination = listen(&listener, family, wildcard)?;
    let text = table(name)?;
    if row(&text, listener.0.ino())?[3] != "0A" {
        return Err("listener missing LISTEN state");
    }
    if row(&text, client.0.ino()).is_ok() {
        return Err("unconnected socket should not be in TCP table");
    }
    ok(client
        .0
        .dispatch_op(SocketOp::Connect { addr: destination }))?;
    // `get_tcp4_sock`: `sk_ack_backlog` of the listener, and no inode for what nobody
    // has accepted.
    let text = table(name)?;
    if row(&text, listener.0.ino())?[4] != "00000000:00000001" {
        return Err("TCP table does not count the listener's queue");
    }
    let destined = row(&text, client.0.ino())?;
    let mut mirrors = text.lines().filter_map(|line| {
        let fields: Vec<_> = line.split_whitespace().collect();
        (fields.get(1) == Some(&destined[2]) && fields.get(2) == Some(&destined[1]))
            .then_some(fields)
    });
    if mirrors.next().is_none_or(|child| child[9] != "0") || mirrors.next().is_some() {
        return Err("a connection that waits for accept is not listed once without an inode");
    }
    let server = accept(&listener)?;
    ok(client.0.dispatch_op(SocketOp::Send {
        buf: b"steam",
        flags: 0,
        addr: None,
    }))?;

    let text = table(name)?;
    let outgoing = row(&text, client.0.ino())?;
    let incoming = row(&text, server.0.ino())?;
    if outgoing[1] != incoming[2] || outgoing[2] != incoming[1] {
        return Err("TCP connection endpoint names do not match");
    }
    for socket in [&listener, &client, &server] {
        if row(&text, socket.0.ino())?[7] != "4242" {
            return Err("TCP table lost the socket creator UID");
        }
    }
    if outgoing[3] != "01" || incoming[3] != "01" || incoming[4] != "00000000:00000005" {
        return Err("TCP table lost established state or receive queue");
    }
    ok(client.0.dispatch_op(SocketOp::Shutdown { how: 1 }))?;
    let text = table(name)?;
    if row(&text, client.0.ino())?[3] != "05" || row(&text, server.0.ino())?[3] != "08" {
        return Err("TCP table has a half-closed connection as an established one");
    }
    let client_inode = client.0.ino();
    let server_inode = server.0.ino();
    let listener_inode = listener.0.ino();
    drop(server);
    drop(client);
    drop(listener);
    let text = table(name)?;
    for inode in [client_inode, server_inode, listener_inode] {
        if row(&text, inode).is_ok() {
            return Err("closed socket retained its procfs inode");
        }
    }
    Ok(())
}

pub fn __test_proc_tcp_loopback_identity() -> TestResult {
    crate::abi_test_support::with_setup(|| {
        let task = crate::handlers::current_task_id();
        let previous = crate::handlers::current_fsuid();
        crate::handlers::__test_set_fsids(task, 4242, 4242);
        let result = (|| {
            for family in [AF_INET, AF_INET6] {
                for wildcard in [false, true] {
                    identity_case(family, wildcard)?;
                }
            }
            Ok(())
        })();
        crate::handlers::__test_set_fsids(task, previous, previous);
        result
    })
}

fn smoke_proc_ipv6_headers_match_lsof() -> TestResult {
    crate::abi_test_support::with_setup(|| {
        for name in ["tcp6", "udp6", "raw6"] {
            let text = table(name)?;
            let header: Vec<_> = text
                .lines()
                .next()
                .ok_or("missing header")?
                .split_whitespace()
                .collect();
            // `IPV6_SEQ_DGRAM_HEADER` goes on with "ref pointer drops".
            let columns = if name == "udp6" { 15 } else { 12 };
            if header.len() != columns || header[2] != "remote_address" || header[11] != "inode" {
                return Err("IPv6 table header rejected by lsof");
            }
        }
        Ok(())
    })
}
kernel_test_in!("userspace/proc_tcp", smoke_proc_ipv6_headers_match_lsof);

#[cfg(feature = "container")]
fn smoke_proc_tcp_loopback_namespace() -> TestResult {
    use crate::socket::{tcp4_loopback_snapshot_in, tcp6_loopback_snapshot_in};
    crate::abi_test_support::with_setup(|| {
        for family in [AF_INET, AF_INET6] {
            let namespace = crate::namespaces::NetNamespace::new_with_loopback();
            let listener = Socket::new(family);
            listener.0.set_net_namespace(namespace.clone());
            let client = Socket::new(family);
            client.0.set_net_namespace(namespace.clone());
            let destination = listen(&listener, family, false)?;
            ok(client
                .0
                .dispatch_op(SocketOp::Connect { addr: destination }))?;
            let server = accept(&listener)?;
            // IPv6 listeners may be stack-backed even for ::1; the local
            // snapshot must contain the two ring-backed connected endpoints.
            let inodes = [client.0.ino(), server.0.ino()];
            let snapshot = |ns| -> Vec<u64> {
                if family == AF_INET {
                    tcp4_loopback_snapshot_in(ns)
                        .iter()
                        .map(|r| r.inode)
                        .collect()
                } else {
                    tcp6_loopback_snapshot_in(ns)
                        .iter()
                        .map(|r| r.inode)
                        .collect()
                }
            };
            let selected = snapshot(namespace.id());
            let initial = snapshot(0);
            if inodes
                .iter()
                .any(|ino| !selected.contains(ino) || initial.contains(ino))
            {
                return Err("loopback TCP snapshot crossed network namespaces");
            }
            // The `Tcp` line of /proc/net/snmp has both ends, and the opens.
            use crate::socket::tcp_established_within_host as established;
            use narf_lib::sysctl::tcp_mib::TcpMib;
            let ctl = narf_lib::sysctl::tcp::of(namespace.id());
            let opens = || {
                [
                    TcpMib::ActiveOpens,
                    TcpMib::PassiveOpens,
                    TcpMib::AttemptFails,
                    TcpMib::OutRsts,
                ]
                .map(|counter| ctl.mib.get(counter))
            };
            if established(namespace.id()) != 2 || opens() != [1, 1, 0, 0] {
                return Err("a connection within the host has other counters");
            }
            let late = Socket::new(family);
            late.0.set_net_namespace(namespace.clone());
            // No listener has port 1 here.
            let nobody = address(family, false, 1);
            match late.0.dispatch_op(SocketOp::Connect { addr: nobody }) {
                SocketOpResult::Err(crate::socket::SockError::ConnectionRefused) => {}
                _ => return Err("a connect to a closed port was not refused"),
            }
            if established(namespace.id()) != 2 || opens() != [2, 1, 1, 1] {
                return Err("a refused connection within the host has other counters");
            }
        }
        Ok(())
    })
}
#[cfg(feature = "container")]
kernel_test_in!("userspace/proc_tcp", smoke_proc_tcp_loopback_namespace);

/// The counters of the `Tcp` line that segments of connections within the host move.
#[cfg(feature = "container")]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Segments {
    passed: u64,
    resets: u64,
    established_resets: u64,
}

/// `net/ipv4/tcp.c`: what a connection between two sockets of a namespace adds to the
/// `Tcp` line of /proc/net/snmp, from its SYN to its end.
#[cfg(feature = "container")]
fn segments_within_host(family: u16) -> Result<(), &'static str> {
    use crate::socket::{
        tcp_established_within_host as established, SockError, IPPROTO_TCP, MSG_MORE, MSG_PEEK,
        SOL_SOCKET, SO_KEEPALIVE, SO_LINGER, TCP_CORK, TCP_KEEPIDLE, TCP_LINGER2, TCP_MAXSEG,
        TCP_NODELAY,
    };
    use narf_lib::sysctl::tcp_mib::TcpMib;
    use narf_net::iface::{change_namespace_loopback, LoopbackChange};

    let namespace = crate::namespaces::NetNamespace::new_with_loopback();
    let net = namespace.id();
    let ctl = narf_lib::sysctl::tcp::of(net);
    let socket = || {
        let socket = Socket::new(family);
        socket.0.set_net_namespace(namespace.clone());
        socket
    };
    let listener = socket();
    let destination = listen(&listener, family, false)?;
    let connect = || {
        let client = socket();
        ok(client.0.dispatch_op(SocketOp::Connect {
            addr: destination.clone(),
        }))?;
        Ok::<_, &'static str>(client)
    };
    let send = |from: &Socket, len: usize| {
        let data = alloc::vec![7; len];
        match from.0.dispatch_op(SocketOp::Send {
            buf: &data,
            flags: 0,
            addr: None,
        }) {
            SocketOpResult::Ok(n) if n == len as u64 => Ok(()),
            _ => Err("setup: the data was not sent whole"),
        }
    };
    let receive = |at: &Socket, len: usize, flags: u32| {
        let mut data = alloc::vec![0; len];
        match at.0.dispatch_op(SocketOp::Recv {
            buf: &mut data,
            flags,
        }) {
            SocketOpResult::Received { n, .. } if n == len => Ok(()),
            _ => Err("setup: the data was not received whole"),
        }
    };
    let set_mtu = |mtu| match change_namespace_loopback(net, LoopbackChange::Mtu(mtu)) {
        Ok(_) => Ok(()),
        Err(_) => Err("setup: lo has no new MTU"),
    };
    let shut = |at: &Socket| ok(at.0.dispatch_op(SocketOp::Shutdown { how: 1 }));
    // What was counted since the last call.
    let before = core::cell::Cell::new(Segments {
        passed: 0,
        resets: 0,
        established_resets: 0,
    });
    let counted = |passed, resets, established_resets, wrong: &'static str| {
        let now = Segments {
            passed: ctl.mib.get(TcpMib::OutSegs),
            resets: ctl.mib.get(TcpMib::OutRsts),
            established_resets: ctl.mib.get(TcpMib::EstabResets),
        };
        let last = before.replace(now);
        let new = Segments {
            passed: now.passed - last.passed,
            resets: now.resets - last.resets,
            established_resets: now.established_resets - last.established_resets,
        };
        let expected = Segments {
            passed,
            resets,
            established_resets,
        };
        // What goes out on `lo` comes in.
        (new == expected && ctl.mib.get(TcpMib::InSegs) == now.passed)
            .then_some(())
            .ok_or(wrong)
    };

    let client = connect()?;
    counted(3, 0, 0, "a handshake is not three segments")?;
    let server = accept(&listener)?;
    // The first data of a connection is acknowledged at once.
    send(&client, 5)?;
    counted(2, 0, 0, "a short write is not a segment and its ACK")?;
    receive(&server, 5, MSG_PEEK)?;
    receive(&server, 5, 0)?;
    counted(0, 0, 0, "data was acknowledged twice")?;
    // Two segments of half a window each.
    send(&client, 65_536)?;
    counted(3, 0, 0, "a full window is not two segments and an ACK")?;
    receive(&server, 65_536, 0)?;
    counted(0, 0, 0, "a full window was acknowledged twice")?;
    // The MSS follows the MTU: 1448 or 1428 bytes.
    set_mtu(1500)?;
    send(&client, 4000)?;
    counted(4, 0, 0, "segments do not follow the MTU of lo")?;
    set_mtu(65_536)?;
    receive(&server, 4000, 0)?;
    counted(0, 0, 0, "several segments were acknowledged twice")?;
    if established(net) != 2 {
        return Err("CurrEstab has not both ends");
    }
    shut(&client)?;
    counted(2, 0, 0, "a shutdown is not a FIN and its ACK")?;
    if established(net) != 1 {
        return Err("CurrEstab has an end whose FIN is sent");
    }
    drop(server);
    counted(2, 0, 0, "a close is not a FIN and its ACK")?;
    drop(client);
    counted(0, 0, 0, "a FIN was sent twice")?;

    // Closed with data that nobody read.
    let client = connect()?;
    let server = accept(&listener)?;
    send(&client, 5)?;
    counted(5, 0, 0, "setup: the second connection")?;
    drop(server);
    counted(1, 1, 2, "a close with unread data is not a reset")?;
    if established(net) != 0 {
        return Err("CurrEstab has an end that was reset");
    }
    drop(client);
    counted(0, 0, 0, "a FIN followed a reset")?;

    // SO_LINGER with no time, after a FIN of the other end.
    let client = connect()?;
    let server = accept(&listener)?;
    shut(&server)?;
    counted(5, 0, 0, "setup: the third connection")?;
    let mut linger = [0; 8];
    linger[..4].copy_from_slice(&1u32.to_ne_bytes());
    ok(client.0.dispatch_op(SocketOp::SetSockOpt {
        level: SOL_SOCKET,
        name: SO_LINGER,
        value: &linger,
    }))?;
    drop(client);
    counted(1, 1, 1, "SO_LINGER with no time is not a reset")?;
    drop(server);
    counted(0, 0, 0, "the other end answered a reset")?;

    // Data for a socket that is closed.
    let client = connect()?;
    drop(accept(&listener)?);
    counted(5, 0, 0, "setup: the fourth connection")?;
    send(&client, 4)?;
    counted(2, 1, 1, "data for a closed socket was not reset")?;
    match client.0.dispatch_op(SocketOp::Send {
        buf: b"late",
        flags: 0,
        addr: None,
    }) {
        SocketOpResult::Err(SockError::Pipe) => {}
        _ => return Err("a send after a reset went through"),
    }
    counted(0, 0, 0, "a send after a reset sent something")?;
    drop(client);

    // A TCP_MAXSEG of 1460 is one: segments of 1448 bytes and the timestamps.
    let client = socket();
    ok(client.0.dispatch_op(SocketOp::SetSockOpt {
        level: IPPROTO_TCP,
        name: TCP_MAXSEG,
        value: &1460u32.to_ne_bytes(),
    }))?;
    ok(client.0.dispatch_op(SocketOp::Connect {
        addr: destination.clone(),
    }))?;
    let server = accept(&listener)?;
    counted(3, 0, 0, "setup: a connection with TCP_MAXSEG")?;
    send(&client, 4344)?;
    receive(&server, 4344, 0)?;
    counted(4, 0, 0, "segments do not follow TCP_MAXSEG")?;
    drop(server);
    drop(client);
    counted(4, 0, 0, "setup: the end of the connection with TCP_MAXSEG")?;

    let set = |at: &Socket, level: u32, name: u32, value: i32| {
        ok(at.0.dispatch_op(SocketOp::SetSockOpt {
            level,
            name,
            value: &value.to_ne_bytes(),
        }))
    };
    // What fills no segment waits while the socket has TCP_CORK, or after MSG_MORE until
    // TCP_NODELAY is set, and goes with a FIN.
    let client = connect()?;
    let server = accept(&listener)?;
    counted(3, 0, 0, "setup: a connection to cork")?;
    set(&client, IPPROTO_TCP, TCP_CORK, 1)?;
    send(&client, 5)?;
    counted(0, 0, 0, "TCP_CORK did not hold a short write")?;
    set(&client, IPPROTO_TCP, TCP_CORK, 0)?;
    counted(2, 0, 0, "without TCP_CORK the short write was not sent")?;
    ok(client.0.dispatch_op(SocketOp::Send {
        buf: b"more",
        flags: MSG_MORE,
        addr: None,
    }))?;
    counted(0, 0, 0, "MSG_MORE did not hold a short write")?;
    set(&client, IPPROTO_TCP, TCP_NODELAY, 1)?;
    counted(2, 0, 0, "TCP_NODELAY did not send what waited")?;
    set(&client, IPPROTO_TCP, TCP_CORK, 1)?;
    send(&client, 5)?;
    shut(&client)?;
    counted(2, 0, 0, "a FIN did not go with what waited")?;
    receive(&server, 14, 0)?;
    drop(server);
    drop(client);
    counted(2, 0, 0, "setup: the end of the corked connection")?;

    // The listener's options are those of what it accepts, and a TCP_LINGER2 below 0
    // leaves the other end no time for its FIN.
    let options = [
        (SOL_SOCKET, SO_KEEPALIVE, 0, 1),
        (IPPROTO_TCP, TCP_KEEPIDLE, 7200, 30_000),
        (IPPROTO_TCP, TCP_LINGER2, 0, -1),
    ];
    for (level, name, _, value) in options {
        set(&listener, level, name, value)?;
    }
    let client = connect()?;
    let server = accept(&listener)?;
    for (level, name, usual, value) in options {
        set(&listener, level, name, usual)?;
        let mut now = [0; 4];
        match server.0.dispatch_op(SocketOp::GetSockOpt {
            level,
            name,
            buf: &mut now,
        }) {
            SocketOpResult::OptValue { .. } if i32::from_ne_bytes(now) == value => {}
            _ => return Err("an accepted socket has not the options of its listener"),
        }
    }
    counted(
        3,
        0,
        0,
        "setup: a connection with the options of the listener",
    )?;
    drop(server);
    counted(
        3,
        1,
        1,
        "a TCP_LINGER2 below 0 is not a FIN, its ACK and a reset",
    )?;
    drop(client);
    counted(0, 0, 0, "the other end sent a FIN after the reset")?;
    // The FIN of the other end came first, so that there is no FIN-WAIT-2.
    let client = connect()?;
    let server = accept(&listener)?;
    set(&server, IPPROTO_TCP, TCP_LINGER2, -1)?;
    drop(client);
    drop(server);
    counted(7, 0, 0, "a close in CLOSE-WAIT is a reset")?;

    // A listener that stops resets what it has not accepted.
    let client = connect()?;
    counted(3, 0, 0, "setup: the fifth connection")?;
    ok(listener.0.dispatch_op(SocketOp::Shutdown { how: 0 }))?;
    counted(1, 1, 2, "a listener that stops sent no reset")?;
    // Nobody listens any more: a SYN and a reset.
    match socket()
        .0
        .dispatch_op(SocketOp::Connect { addr: destination })
    {
        SocketOpResult::Err(SockError::ConnectionRefused) => {}
        _ => return Err("a connect to a stopped listener was not refused"),
    }
    counted(2, 1, 0, "a refused connect is not two segments")?;
    drop(client);
    Ok(())
}

#[cfg(feature = "container")]
fn smoke_snmp_counts_segments_within_the_host() -> TestResult {
    crate::abi_test_support::with_setup(|| {
        segments_within_host(AF_INET)?;
        segments_within_host(AF_INET6)
    })
}
#[cfg(feature = "container")]
kernel_test_in!(
    "userspace/proc_tcp",
    smoke_snmp_counts_segments_within_the_host
);

/// `tcp_time_wait`, `inet_twsk_alloc`: the end of a connection within the host that sent the
/// first FIN is listed without an inode, in FIN-WAIT-2 once its socket is closed and in
/// TIME-WAIT after the other end's FIN. It keeps its port. A reset ends it.
fn time_wait_within_host(family: u16) -> Result<(), &'static str> {
    use crate::socket::SockError;
    use narf_net::tcp::tw;

    let name = if family == AF_INET { "tcp" } else { "tcp6" };
    let listener = Socket::new(family);
    let destination = listen(&listener, family, false)?;
    let connect = || {
        let client = Socket::new(family);
        ok(client.0.dispatch_op(SocketOp::Connect {
            addr: destination.clone(),
        }))?;
        let server = accept(&listener)?;
        let bound = client.0.local_addr().ok_or("missing local address")?;
        let port = u16::from_be_bytes([bound.body[0], bound.body[1]]);
        Ok::<_, &'static str>((client, server, port))
    };
    // The state and the timer of the end with this local port that has no socket.
    let left = |port: u16| -> Result<Option<(String, String)>, &'static str> {
        let text = table(name)?;
        let suffix = alloc::format!(":{port:04X}");
        let mut rows = text.lines().skip(1).filter_map(|line| {
            let fields: Vec<_> = line.split_whitespace().collect();
            let ours = fields.get(1)?.ends_with(&suffix) && fields.get(9) == Some(&"0");
            ours.then(|| (fields[3].into(), fields[5].into()))
        });
        Ok(rows.next())
    };
    let waits = |port, state: &str| match left(port)? {
        Some((found, timer)) => Ok(found == state && timer.starts_with("03:")),
        None => Ok::<_, &'static str>(false),
    };
    let bind = |port| {
        let late = Socket::new(family);
        late.0.dispatch_op(SocketOp::Bind {
            addr: address(family, false, port),
        })
    };

    let (client, server, port) = connect()?;
    if left(port)?.is_some() {
        return Err("a connection that is open is listed without a socket");
    }
    drop(client);
    if !waits(port, "05")? {
        return Err("a closed end is not listed in FIN-WAIT-2");
    }
    drop(server);
    if !waits(port, "06")? {
        return Err("a closed connection is not listed in TIME-WAIT");
    }
    if !matches!(bind(port), SocketOpResult::Err(SockError::AddrInUse)) {
        return Err("a connection in TIME-WAIT does not hold its port");
    }
    tw::__clear();
    ok(bind(port)).map_err(|_| "the port is not free after TIME-WAIT")?;

    // Shut down first, and closed after the other end's FIN.
    let (client, server, port) = connect()?;
    ok(client.0.dispatch_op(SocketOp::Shutdown { how: 1 }))?;
    drop(server);
    let inode = client.0.ino();
    if !waits(port, "06")? || row(&table(name)?, inode).is_ok() {
        return Err("an open socket does not leave its connection to TIME-WAIT");
    }
    drop(client);

    // Data for the closed end is answered with a reset.
    let (client, server, port) = connect()?;
    drop(client);
    ok(server.0.dispatch_op(SocketOp::Send {
        buf: b"late",
        flags: 0,
        addr: None,
    }))?;
    if left(port)?.is_some() {
        return Err("a reset leaves something of the connection");
    }
    drop(server);
    tw::__clear();
    Ok(())
}

fn smoke_proc_tcp_time_wait_within_the_host() -> TestResult {
    crate::abi_test_support::with_setup(|| {
        time_wait_within_host(AF_INET)?;
        time_wait_within_host(AF_INET6)
    })
}
kernel_test_in!(
    "userspace/proc_tcp",
    smoke_proc_tcp_time_wait_within_the_host
);
