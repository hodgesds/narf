// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Related Linux source: net/ipv4/inet_diag.c, net/ipv4/tcp_ipv4.c (get_tcp4_sock).
// Linux kernel credits: see LICENSES.md.

//! What `sock_diag` says of connections within this host, and of a socket's options.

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

/// `idiag_cookie` of a request that takes any socket.
const NO_COOKIE: [u8; 8] = [0xff; 8];

/// What a request asks beside the family and the protocol.
struct Asked<'a> {
    /// `idiag_ext`.
    ext: u8,
    states: u32,
    /// Ports and addresses.
    id: &'a [u8],
    cookie: [u8; 8],
    /// The attribute INET_DIAG_REQ_BYTECODE.
    filter: &'a [u8],
}

/// What a request with `flags` for the TCP sockets of `family` with the ports and
/// addresses `id`, and with the attribute INET_DIAG_REQ_BYTECODE `filter`, gives.
fn sockets(family: u64, flags: u16, id: &[u8], filter: &[u8]) -> Result<Vec<Listed>, i32> {
    let asked = Asked {
        ext: 0,
        states: u32::MAX,
        id,
        cookie: NO_COOKIE,
        filter,
    };
    let messages = answers(family, flags, &asked)?;
    Ok(messages.iter().map(|message| read(message)).collect())
}

/// Each `struct inet_diag_msg` with its attributes that a request gives.
fn answers(family: u64, flags: u16, asked: &Asked<'_>) -> Result<Vec<Vec<u8>>, i32> {
    const FAILED: i32 = 1;
    let mut body = alloc::vec![family as u8, IPPROTO_TCP as u8, asked.ext, 0];
    body.extend_from_slice(&asked.states.to_ne_bytes());
    body.extend_from_slice(asked.id);
    body.resize(48, 0);
    body.extend_from_slice(&asked.cookie);
    if !asked.filter.is_empty() {
        body.extend_from_slice(&(4 + asked.filter.len() as u16).to_ne_bytes());
        body.extend_from_slice(&1u16.to_ne_bytes());
        body.extend_from_slice(asked.filter);
    }
    let mut request = Vec::new();
    request.extend_from_slice(&(16 + body.len() as u32).to_ne_bytes());
    request.extend_from_slice(&20u16.to_ne_bytes()); // SOCK_DIAG_BY_FAMILY
    request.extend_from_slice(&(1 | flags).to_ne_bytes());
    request.extend_from_slice(&[0; 8]);
    request.extend_from_slice(&body);

    let fd = open_netlink(NETLINK_SOCK_DIAG).map_err(|_| FAILED)?;
    let asked = netlink_send(fd, &request) == Some(request.len() as i64);
    let mut answers = Vec::new();
    let result = loop {
        let messages = netlink_messages(fd).unwrap_or_default();
        if !asked || messages.is_empty() {
            break Err(FAILED);
        }
        let mut end = None;
        for message in &messages {
            match nlmsg_type_of(message) {
                20 if message.len() >= 88 => answers.push(message[16..].to_vec()),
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
    result.map(|()| answers)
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

/// The attributes of a `struct inet_diag_msg`, by their types.
fn attributes(message: &[u8]) -> Vec<(u16, Vec<u8>)> {
    let mut found = Vec::new();
    let mut rest = message.get(72..).unwrap_or_default();
    while let [low, high, kind_low, kind_high, ..] = rest {
        let len = usize::from(u16::from_ne_bytes([*low, *high]));
        let Some(data) = rest.get(4..len) else {
            break;
        };
        let kind = u16::from_ne_bytes([*kind_low, *kind_high]);
        found.push((kind, data.to_vec()));
        rest = rest.get(len.next_multiple_of(4)..).unwrap_or_default();
    }
    found
}

/// `inet_diag_msg_attrs_fill`, `inet_sk_diag_fill`: an answer has the attributes that were
/// asked for, in their order, and the cookie of the socket. A request with the cookie of
/// another socket finds none, and one for no state lists none.
fn smoke_abi_sock_diag_tells_what_is_asked() -> TestResult {
    const PORT: u16 = 46_274;
    const ENOENT: i32 = -2;
    const SO_COOKIE: u64 = 57;
    const TCP_INFO: u64 = 11;
    with_setup(|| {
        let listener = listening(At::Inet6(ANY6), PORT)?;
        let client = socket_for(At::Inet6(LOOP6), SOCK_STREAM)?;
        for (level, name, value) in [
            // IP_TOS, IP_RECVERR, IP_FREEBIND, IPV6_TCLASS and SO_PRIORITY.
            (so::IPPROTO_IP, 1, 0x28),
            (so::IPPROTO_IP, 11, 1),
            (so::IPPROTO_IP, 15, 1),
            (so::IPPROTO_IPV6, 67, 0x48),
            (SOL_SOCKET, 12, 5),
        ] {
            if sockopt_set_int(client, level, name, value)? != 0 {
                return Err("an option was refused");
            }
        }
        if connect_at(client, At::Inet6(LOOP6), PORT) != Some(0) || end(client) != Some(0) {
            return Err("connect or shutdown failed");
        }
        let (server, _) = accept(listener)?;
        let mut cookie = [0u8; 8];
        let mut info = [0u8; 512];
        let (_, len) = sockopt_get(client, IPPROTO_TCP, TCP_INFO, &mut info)?;
        if sockopt_get(client, SOL_SOCKET, SO_COOKIE, &mut cookie)?.0 != 0 {
            return Err("SO_COOKIE was refused");
        }

        let mut id = ports(name(client, false)?.2, PORT).to_vec();
        id.extend_from_slice(&LOOP6);
        id.extend_from_slice(&LOOP6);
        let one = |ext: u8, cookie: [u8; 8]| {
            let asked = Asked {
                ext,
                states: 0,
                id: &id,
                cookie,
                filter: &[],
            };
            answers(AF_INET6, 0, &asked)
        };
        // CONG, TOS, TCLASS and INFO.
        let Ok(answer) = one(1 << 3 | 1 << 4 | 1 << 5 | 1 << 1, cookie) else {
            return Err("the socket is not found with its cookie");
        };
        if answer[0][44..52] != cookie {
            return Err("the answer does not have the cookie of the socket");
        }
        let mut told = attributes(&answer[0]);
        // INET_DIAG_MARK, for who may know it, and INET_DIAG_CGROUP_ID.
        told.retain(|(kind, _)| !matches!(kind, 15 | 21));
        // `tcpi_last_data_sent`, `tcpi_last_data_recv` and `tcpi_last_ack_recv` count the
        // milliseconds since, and grow from one question to the next.
        for (kind, later) in &mut told {
            if *kind != 2 {
                continue;
            }
            for at in [44, 52, 56] {
                let ago = |info: &[u8]| {
                    let field = <[u8; 4]>::try_from(info.get(at..at + 4)?).ok()?;
                    Some(u32::from_ne_bytes(field))
                };
                if ago(later) < ago(&info) {
                    return Err("less time has passed at the later question");
                }
                if let Some(field) = later.get_mut(at..at + 4) {
                    field.copy_from_slice(&info[at..at + 4]);
                }
            }
        }
        let expected = [
            // SEND_SHUTDOWN.
            (8, Vec::from([2])),
            (5, Vec::from([0x28])),
            (6, Vec::from([0x48])),
            // INET_DIAG_CLASS_ID.
            (17, Vec::from(5u32.to_ne_bytes())),
            // recverr, is_icsk, freebind, mc_loop and mc_all.
            (22, Vec::from([0b0101_0111, 0])),
            (2, info[..len as usize].to_vec()),
            (4, Vec::from(*b"cubic\0")),
        ];
        if told != expected {
            return Err("the attributes are not those that were asked for");
        }
        let few = one(0, NO_COOKIE).map(|answer| attributes(&answer[0]).len());
        if !matches!(few, Ok(2..=4)) {
            return Err("an answer has attributes that were not asked for");
        }
        let mut other = cookie;
        other[0] ^= 1;
        if one(0, other) != Err(ENOENT) {
            return Err("another socket's cookie finds the socket");
        }

        // By states: none, and TCP_BOUND_INACTIVE.
        let holder = bound(At::Inet6(LOOP6), SOCK_STREAM, PORT + 1)?;
        let of_port = ports(PORT + 1, 0);
        let states = |states: u32| {
            let asked = Asked {
                ext: 0,
                states,
                id: &of_port,
                cookie: NO_COOKIE,
                filter: &[],
            };
            answers(AF_INET6, NLM_F_DUMP, &asked).map(|answers| {
                let states = answers.iter().map(|answer| read(answer).state);
                states.collect::<Vec<u8>>()
            })
        };
        if states(0) != Ok(Vec::new()) || states(!(1 << 13)) != Ok(Vec::new()) {
            return Err("a socket is listed that has none of the states");
        }
        // TCP_CLOSE.
        if states(1 << 13) != Ok(Vec::from([7])) {
            return Err("a socket that is only bound is not listed");
        }
        sockopt_close(&[holder, client, server, listener]);
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/dual-stack",
    smoke_abi_sock_diag_tells_what_is_asked
);

/// `bbr_get_info`, `tcp_compute_delivery_rate`: an end of a connection within the host that
/// has chosen BBR tells its figures, and TCP_INFO how fast it delivered.
fn smoke_abi_sock_diag_tells_rates_within_the_host() -> TestResult {
    const PORT: u16 = 46_278;
    const TCP_INFO: u64 = 11;
    const TCP_CONGESTION: u64 = 13;
    const INET_DIAG_BBRINFO: u16 = 16;
    const DELIVERY_RATE: usize = 160;
    with_setup(|| {
        let listener = listening(At::Inet(LOOP4), PORT)?;
        let client = socket_for(At::Inet(LOOP4), SOCK_STREAM)?;
        if connect_at(client, At::Inet(LOOP4), PORT) != Some(0) {
            return Err("connect failed");
        }
        let (server, _) = accept(listener)?;
        let figures = || -> Result<Option<usize>, &'static str> {
            let asked = Asked {
                // INET_DIAG_VEGASINFO.
                ext: 1 << 2,
                states: u32::MAX,
                id: &ports(0, PORT),
                cookie: NO_COOKIE,
                filter: &[],
            };
            let found = answers(AF_INET, NLM_F_DUMP, &asked).map_err(|_| "a dump failed")?;
            let [client] = &found[..] else {
                return Err("the connecting end is not listed once");
            };
            let mut told = attributes(client).into_iter();
            Ok(told.find_map(|(kind, data)| (kind == INET_DIAG_BBRINFO).then_some(data.len())))
        };
        let choose = |name: &[u8]| sockopt_set(client, IPPROTO_TCP, TCP_CONGESTION, name);
        if choose(b"cubic")? != 0 || figures()?.is_some() {
            return Err("CUBIC has figures of BBR");
        }
        if choose(b"bbr")? != 0 || figures()? != Some(20) {
            return Err("BBR has no figures within the host");
        }
        if send(client, b"narf") != Some(4) {
            return Err("send failed");
        }
        let mut info = [0u8; 248];
        let (_, len) = sockopt_get(client, IPPROTO_TCP, TCP_INFO, &mut info)?;
        let rate = &info[DELIVERY_RATE..DELIVERY_RATE + 8];
        if (len as usize) < DELIVERY_RATE + 8 || rate == [0; 8] {
            return Err("TCP_INFO has no delivery rate");
        }
        sockopt_close(&[server, client, listener]);
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/dual-stack",
    smoke_abi_sock_diag_tells_rates_within_the_host
);

/// `cgroup_sk_alloc`, `cgroup_sk_clone`: INET_DIAG_CGROUP_ID is the cgroup that the maker of
/// the socket was in, for an accepted one that of its listener, and a filter may ask for it.
#[cfg(feature = "cgroup")]
fn smoke_abi_sock_diag_tells_the_cgroup() -> TestResult {
    use narf_filesystem::cgroupfs::{attach_by_path, cgroup_by_path, task_exited, task_released};
    const PORT: u16 = 46_276;
    const DIR: &[u8] = b"/sys/fs/cgroup/t_sockcg\0";
    const INET_DIAG_CGROUP_ID: u16 = 21;
    const INET_DIAG_BC_CGROUP_COND: u8 = 13;
    with_setup(|| {
        task_exited(FAKE_TASK);
        task_released(FAKE_TASK);
        let _ = call_rmdir(DIR.as_ptr() as u64);
        if call_mkdir(DIR.as_ptr() as u64, 0o755) != Some(0) {
            return Err("mkdir of the test cgroup failed");
        }
        let outcome = (|| {
            let id_of = |path: &str| {
                let cgroup = cgroup_by_path(path).ok_or("a cgroup is gone")?;
                Ok::<_, &'static str>(cgroup.cgroup_id())
            };
            let (ours, root) = (id_of("/t_sockcg")?, id_of("/")?);
            let moved = |path: &str| attach_by_path(path, FAKE_TASK).map_err(|_| "a move failed");
            moved("/t_sockcg")?;
            let listener = listening(At::Inet(LOOP4), PORT)?;
            moved("/")?;
            let client = socket_for(At::Inet(LOOP4), SOCK_STREAM)?;
            if connect_at(client, At::Inet(LOOP4), PORT) != Some(0) {
                return Err("connect failed");
            }
            let (server, _) = accept(listener)?;
            // The states of the sockets with these ports, which are in the cgroup `id`.
            let within = |id: u64, ports: [u8; 4]| {
                let mut filter = Vec::from([INET_DIAG_BC_CGROUP_COND, 12, 0, 0]);
                filter[2..].copy_from_slice(&16u16.to_ne_bytes());
                filter.extend_from_slice(&id.to_ne_bytes());
                let asked = Asked {
                    ext: 0,
                    states: u32::MAX,
                    id: &ports,
                    cookie: NO_COOKIE,
                    filter: &filter,
                };
                let found = answers(AF_INET, NLM_F_DUMP, &asked).map_err(|_| "a dump failed")?;
                let told = Vec::from(id.to_ne_bytes());
                let is_told = |message: &Vec<u8>| {
                    attributes(message).contains(&(INET_DIAG_CGROUP_ID, told.clone()))
                };
                if !found.iter().all(is_told) {
                    return Err("a socket does not tell the cgroup that it was found by");
                }
                let mut states: Vec<u8> = found.iter().map(|one| read(one).state).collect();
                states.sort_unstable();
                Ok(states)
            };
            if within(ours, ports(PORT, 0))? != [ESTABLISHED, LISTEN] {
                return Err("a listener or its connection is not in the cgroup of its maker");
            }
            if within(root, ports(0, PORT))? != [ESTABLISHED]
                || !within(ours, ports(0, PORT))?.is_empty()
            {
                return Err("a socket is not in the cgroup its maker moved to before");
            }
            sockopt_close(&[server, client, listener]);
            Ok(())
        })();
        task_exited(FAKE_TASK);
        task_released(FAKE_TASK);
        let _ = call_rmdir(DIR.as_ptr() as u64);
        outcome
    })
}
#[cfg(feature = "cgroup")]
kernel_test_in!(
    "syscall_abi/dual-stack",
    smoke_abi_sock_diag_tells_the_cgroup
);
