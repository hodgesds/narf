// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Related Linux source: net/ipv4/inet_diag.c, net/ipv4/tcp_ipv4.c (get_tcp4_sock).
// Linux kernel credits: see LICENSES.md.

//! What `sock_diag` says of connections within this host.

use super::*;

const LISTEN: u8 = 10;
const ESTABLISHED: u8 = 1;
const FIN_WAIT2: u8 = 5;
const CLOSE_WAIT: u8 = 8;
const NLM_F_DUMP: u16 = 0x300;

/// `struct inet_diag_msg`, as far as the tests look at it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Listed {
    state: u8,
    sport: u16,
    dport: u16,
    src: [u8; 16],
    dst: [u8; 16],
    rqueue: u32,
    wqueue: u32,
    uid: u32,
    inode: u32,
}

/// What a request with `flags` for the TCP sockets of `family` with the ports and
/// addresses `id`, and with the attribute INET_DIAG_REQ_BYTECODE `filter`, gives.
fn sockets(family: u64, flags: u16, id: &[u8], filter: &[u8]) -> Result<Vec<Listed>, i32> {
    const FAILED: i32 = 1;
    let mut body = alloc::vec![family as u8, IPPROTO_TCP as u8, 0, 0];
    body.extend_from_slice(&u32::MAX.to_ne_bytes());
    body.extend_from_slice(id);
    body.resize(48, 0);
    // idiag_cookie: none.
    body.extend_from_slice(&[0xff; 8]);
    if !filter.is_empty() {
        body.extend_from_slice(&(4 + filter.len() as u16).to_ne_bytes());
        body.extend_from_slice(&1u16.to_ne_bytes());
        body.extend_from_slice(filter);
    }
    let mut request = Vec::new();
    request.extend_from_slice(&(16 + body.len() as u32).to_ne_bytes());
    request.extend_from_slice(&20u16.to_ne_bytes()); // SOCK_DIAG_BY_FAMILY
    request.extend_from_slice(&(1 | flags).to_ne_bytes());
    request.extend_from_slice(&[0; 8]);
    request.extend_from_slice(&body);

    let fd = open_netlink(NETLINK_SOCK_DIAG).map_err(|_| FAILED)?;
    let asked = netlink_send(fd, &request) == Some(request.len() as i64);
    let mut listed = Vec::new();
    let result = loop {
        let messages = netlink_messages(fd).unwrap_or_default();
        if !asked || messages.is_empty() {
            break Err(FAILED);
        }
        let mut end = None;
        for message in &messages {
            match nlmsg_type_of(message) {
                20 if message.len() >= 88 => listed.push(read(&message[16..])),
                // NLMSG_ERROR and NLMSG_DONE.
                2 | 3 => {
                    let word = [message[16], message[17], message[18], message[19]];
                    end = Some(i32::from_ne_bytes(word));
                }
                _ => end = Some(FAILED),
            }
        }
        match end {
            Some(0) => break Ok(()),
            Some(errno) => break Err(errno),
            None if flags == 0 => break Ok(()),
            None => {}
        }
    };
    sockopt_close(&[fd]);
    result.map(|()| listed)
}

fn read(message: &[u8]) -> Listed {
    let port = |at: usize| u16::from_be_bytes([message[at], message[at + 1]]);
    let word = |at: usize| {
        let bytes = [
            message[at],
            message[at + 1],
            message[at + 2],
            message[at + 3],
        ];
        u32::from_ne_bytes(bytes)
    };
    let addr = |at: usize| {
        let mut addr = [0; 16];
        addr.copy_from_slice(&message[at..at + 16]);
        addr
    };
    Listed {
        state: message[1],
        sport: port(4),
        dport: port(6),
        src: addr(8),
        dst: addr(24),
        rqueue: word(56),
        wqueue: word(60),
        uid: word(64),
        inode: word(68),
    }
}

/// `idiag_sport` and `idiag_dport`.
fn ports(sport: u16, dport: u16) -> [u8; 4] {
    let ([a, b], [c, d]) = (sport.to_be_bytes(), dport.to_be_bytes());
    [a, b, c, d]
}

/// A dump of the sockets with the local port `sport` and the remote port `dport`, 0 for
/// any.
fn dump(family: u64, sport: u16, dport: u16) -> Result<Vec<Listed>, &'static str> {
    sockets(family, NLM_F_DUMP, &ports(sport, dport), &[]).map_err(|_| "a sock_diag dump failed")
}

fn send(fd: u64, text: &[u8]) -> Option<i64> {
    let args = a3(fd, text.as_ptr() as u64, text.len() as u64, 0);
    call(Syscall::SocketSend.raw(), args)
}

/// `tcpi_state`.
fn tcp_state(fd: u64) -> Result<u8, &'static str> {
    const TCP_INFO: u64 = 11;
    Ok(sockopt_get_int(fd, IPPROTO_TCP, TCP_INFO)?.to_ne_bytes()[0])
}

/// shutdown(SHUT_WR).
fn end(fd: u64) -> Option<i64> {
    call(Syscall::SocketShutdown.raw(), a1(fd, 1))
}

/// `inet_diag_dump_icsk`: a connection within this host is listed at both ends, each in
/// the family of its socket, with its state and what waits to be read, and from the
/// handshake on, when the end that accept(2) will give has no inode yet.
fn smoke_abi_sock_diag_lists_connections_within_the_host() -> TestResult {
    const PORT: u16 = 46_270;
    with_setup(|| {
        // A listener that the stack knows and one that only this host reaches.
        for at in [At::Inet6(ANY6), At::Inet6(mapped(LOOP4))] {
            let listener = listening(at, PORT)?;
            let client = socket_for(At::Inet(LOOP4), SOCK_STREAM)?;
            if connect_at(client, At::Inet(LOOP4), PORT) != Some(0) {
                return Err("connect failed");
            }
            let port = name(client, false)?.2;
            let mut narrow = [0; 16];
            narrow[..4].copy_from_slice(&LOOP4);

            let waiting = dump(AF_INET6, PORT, 0)?;
            let of = |state: u8| waiting.iter().filter(move |socket| socket.state == state);
            let (Some(listens), Some(child)) = (of(LISTEN).next(), of(ESTABLISHED).next()) else {
                return Err("the listener or its connection is not listed");
            };
            if waiting.len() != 2 || listens.inode == 0 || listens.rqueue != 1 {
                return Err("the listener's queue does not count the connection");
            }
            if listens.wqueue != 8 {
                return Err("the listener does not say what its queue holds at most");
            }
            if (child.dport, child.src, child.dst) != (port, mapped(LOOP4), mapped(LOOP4))
                || child.inode != 0
            {
                return Err("a connection that waits for accept is not listed as one");
            }
            let of_client = dump(AF_INET, port, PORT)?;
            let [near] = of_client[..] else {
                return Err("the connecting end is not listed once");
            };
            if near.state != ESTABLISHED
                || (near.src, near.dst) != (narrow, narrow)
                || near.inode == 0
                || near.uid != child.uid
            {
                return Err("the connecting end is not listed with what it is");
            }

            let (server, _) = accept(listener)?;
            if send(client, b"narf") != Some(4) || end(client) != Some(0) {
                return Err("send or shutdown failed");
            }
            let far = dump(AF_INET6, PORT, port)?;
            let near = dump(AF_INET, port, PORT)?;
            let ([far], [near]) = (&far[..], &near[..]) else {
                return Err("the ends of a half-closed connection are not listed");
            };
            if (far.state, far.rqueue) != (CLOSE_WAIT, 4) || near.state != FIN_WAIT2 {
                return Err("a half-closed connection is not listed in its state");
            }
            if far.inode == 0 || far.inode == near.inode {
                return Err("the accepted end has no inode of its own");
            }
            if (tcp_state(server)?, tcp_state(client)?) != (CLOSE_WAIT, FIN_WAIT2) {
                return Err("TCP_INFO does not have the state of a half-closed connection");
            }
            if end(server) != Some(0) || !dump(AF_INET6, PORT, port)?.is_empty() {
                return Err("a connection that is over is still listed");
            }
            sockopt_close(&[server, client, listener]);
            if !dump(AF_INET6, PORT, 0)?.is_empty() {
                return Err("a closed listener is still listed");
            }
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/dual-stack",
    smoke_abi_sock_diag_lists_connections_within_the_host
);

/// `inet_diag_bc_sk`, `inet_diag_find_one_icsk`: a dump lists what its filter picks, and
/// a request for one socket gives the connection with the addresses, or else the
/// listener that a connection to them would reach.
fn smoke_abi_sock_diag_finds_what_is_asked() -> TestResult {
    const PORT: u16 = 46_271;
    const ENOENT: i32 = -2;
    with_setup(|| {
        let listener = listening(At::Inet([0; 4]), PORT)?;
        let fds = [
            socket_for(At::Inet(LOOP4), SOCK_STREAM)?,
            bound(At::Inet(OTHER4), SOCK_STREAM, PORT + 1)?,
        ];
        for fd in fds {
            if connect_at(fd, At::Inet(LOOP4), PORT) != Some(0) {
                return Err("connect failed");
            }
        }
        // Remote port PORT.
        let to_port = |then: [u8; 4]| {
            let mut filter = Vec::new();
            filter.extend_from_slice(&[12, 8]);
            filter.extend_from_slice(&16u16.to_ne_bytes());
            filter.extend_from_slice(&[0, 0]);
            filter.extend_from_slice(&PORT.to_ne_bytes());
            filter.extend_from_slice(&then);
            filter
        };
        let [no, no2] = 8u16.to_ne_bytes();
        // Of these, every one, and then the ones whose port the kernel chose.
        let every = sockets(AF_INET, NLM_F_DUMP, &[], &to_port([0, 4, 0, 0]));
        let chosen = sockets(AF_INET, NLM_F_DUMP, &[], &to_port([6, 4, no, no2]));
        let (Ok(every), Ok(chosen)) = (every, chosen) else {
            return Err("a filtered dump failed");
        };
        if every.len() != 2 {
            return Err("the filter by the remote port does not pick both sockets");
        }
        if chosen.len() != 1 || chosen[0].sport != name(fds[0], false)?.2 {
            return Err("the filter does not pick the socket whose port the kernel chose");
        }
        let one = |src: [u8; 4], sport: u16, dst: [u8; 4], dport: u16| {
            let mut id = ports(sport, dport).to_vec();
            for addr in [src, dst] {
                id.extend_from_slice(&addr);
                id.extend_from_slice(&[0; 12]);
            }
            sockets(AF_INET, 0, &id, &[])
        };
        let states = |found: Result<Vec<Listed>, i32>| {
            found.map(|found| found.iter().map(|one| one.state).collect::<Vec<_>>())
        };
        if states(one(OTHER4, PORT + 1, LOOP4, PORT)) != Ok(alloc::vec![ESTABLISHED]) {
            return Err("the connection is not found by its addresses");
        }
        if states(one(LOOP4, PORT, OTHER4, PORT + 2)) != Ok(alloc::vec![LISTEN]) {
            return Err("the listener is not found where there is no connection");
        }
        if states(one(LOOP4, PORT + 3, OTHER4, PORT)) != Err(ENOENT) {
            return Err("a socket that is not there is not ENOENT");
        }
        sockopt_close(&[fds[0], fds[1], listener]);
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/dual-stack",
    smoke_abi_sock_diag_finds_what_is_asked
);
