// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Related Linux source: net/core/sock_reuseport.c (reuseport_select_sock,
// reuseport_attach_prog, reuseport_detach_prog), net/ipv4/inet_hashtables.c and
// net/ipv4/udp.c (compute_score).
// Linux kernel credits: see LICENSES.md.

//! Which of the sockets on one port gets a connection or a datagram.

use super::*;

const SO_ATTACH_REUSEPORT_CBPF: u64 = 51;
const SO_ATTACH_REUSEPORT_EBPF: u64 = 52;
const SO_DETACH_REUSEPORT_BPF: u64 = 68;
const ENOENT: i64 = -2;
const EBADF: i64 = -9;
/// `ld b [k]`, `ret #k` and `ret a` of classic BPF.
const LD_B: u16 = 0x30;
const RET_K: u16 = 0x06;
const RET_A: u16 = 0x16;

fn attach(fd: u64, program: &[(u16, u32)]) -> Result<i64, &'static str> {
    let mut image = Vec::new();
    for (code, k) in program {
        image.extend_from_slice(&code.to_ne_bytes());
        image.extend_from_slice(&[0, 0]);
        image.extend_from_slice(&k.to_ne_bytes());
    }
    let mut fprog = [0u8; 16];
    fprog[..2].copy_from_slice(&(program.len() as u16).to_ne_bytes());
    fprog[8..].copy_from_slice(&(image.as_ptr() as u64).to_ne_bytes());
    sockopt_set(fd, SOL_SOCKET, SO_ATTACH_REUSEPORT_CBPF, &fprog)
}

/// A socket on `at` with SO_REUSEPORT, which listens if it is a TCP one.
/// `device` is the one it is bound to, 0 for none.
fn member(at: At, kind: u64, port: u16, device: i32) -> Result<u64, &'static str> {
    let fd = socket_for(at, kind)?;
    if sockopt_set_int(fd, SOL_SOCKET, so::SO_REUSEPORT, 1)? != 0
        || sockopt_set_int(fd, SOL_SOCKET, so::SO_BINDTOIFINDEX, device)? != 0
        || bind_at(fd, at, port) != Some(0)
    {
        return Err("bind with SO_REUSEPORT failed");
    }
    if kind == SOCK_STREAM && call(Syscall::SocketListen.raw(), a1(fd, 8)) != Some(0) {
        return Err("listen failed");
    }
    Ok(fd)
}

/// Which one of `sockets` gets a connection to `at`, or the datagram `text`.
fn taker(
    sockets: &[u64],
    kind: u64,
    at: At,
    port: u16,
    text: &[u8],
) -> Result<usize, &'static str> {
    let client = socket_for(at, kind)?;
    if connect_at(client, at, port) != Some(0) {
        return Err("connect failed");
    }
    if kind == SOCK_DGRAM && send_to(client, text, &[], &[]) != Some(text.len() as i64) {
        return Err("send failed");
    }
    let mut taker = None;
    for (number, &fd) in sockets.iter().enumerate() {
        let got = match kind {
            SOCK_STREAM => accept(fd).map(|(conn, _)| sockopt_close(&[conn])).is_ok(),
            _ => receive(fd)?.is_some(),
        };
        if got && taker.replace(number).is_some() {
            return Err("two sockets got it");
        }
    }
    sockopt_close(&[client]);
    taker.ok_or("no socket got it")
}

const PLACES: [At; 2] = [At::Inet(LOOP4), At::Inet6(LOOP6)];

/// `SO_ATTACH_REUSEPORT_CBPF`: the program of a group gives the number of the
/// socket, in the order in which they joined, whichever of them it was attached
/// to. It starts at what is behind the header of UDP. The last socket takes the
/// number of one that is closed.
fn smoke_abi_reuseport_program_chooses_the_socket() -> TestResult {
    const PORT: u16 = 46_250;
    with_setup(|| {
        for kind in KINDS {
            for at in PLACES {
                let mut sockets = [0u64; 3];
                for slot in &mut sockets {
                    *slot = member(at, kind, PORT, 0)?;
                }
                for number in [2, 0, 1] {
                    if attach(sockets[number], &[(RET_K, number as u32)])? != 0 {
                        return Err("SO_ATTACH_REUSEPORT_CBPF failed");
                    }
                    if taker(&sockets, kind, at, PORT, b"x")? != number {
                        return Err("the program did not choose the socket");
                    }
                }
                if kind == SOCK_DGRAM {
                    if attach(sockets[0], &[(LD_B, 0), (RET_A, 0)])? != 0 {
                        return Err("SO_ATTACH_REUSEPORT_CBPF failed");
                    }
                    for number in [1u8, 2, 0] {
                        if taker(&sockets, kind, at, PORT, &[number])? != usize::from(number) {
                            return Err("the program did not read the datagram");
                        }
                    }
                }
                if attach(sockets[1], &[(RET_K, 0)])? != 0 {
                    return Err("SO_ATTACH_REUSEPORT_CBPF failed");
                }
                sockopt_close(&sockets[..1]);
                if taker(&sockets[1..], kind, at, PORT, b"x")? != 1 {
                    return Err("the last socket is not in the place of the closed one");
                }
                sockopt_close(&sockets[1..]);
            }
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/dual-stack",
    smoke_abi_reuseport_program_chooses_the_socket
);

/// `reuseport_attach_prog`, `reuseport_detach_prog`, `__get_filter`.
fn smoke_abi_reuseport_program_errnos() -> TestResult {
    const PORT: u16 = 46_251;
    const SO_LOCK_FILTER: u64 = 44;
    let accept_all = [(RET_K, 0)];
    let detach = |fd| sockopt_set_int(fd, SOL_SOCKET, SO_DETACH_REUSEPORT_BPF, 0);
    with_setup(|| {
        for kind in KINDS {
            let at = At::Inet(LOOP4);
            let fd = socket_for(at, kind)?;
            if (attach(fd, &accept_all)?, detach(fd)?) != (EINVAL, EINVAL) {
                return Err("a program without SO_REUSEPORT is not EINVAL");
            }
            if sockopt_set_int(fd, SOL_SOCKET, so::SO_REUSEPORT, 1)? != 0 || detach(fd)? != ENOENT {
                return Err("SO_DETACH_REUSEPORT_BPF without a program is not ENOENT");
            }
            if attach(fd, &[])? != EINVAL || attach(fd, &[(LD_B, 0)])? != EINVAL {
                return Err("a program that does not end is not EINVAL");
            }
            if (attach(fd, &accept_all)?, detach(fd)?, detach(fd)?) != (0, 0, ENOENT) {
                return Err("a socket without a port does not take a program");
            }
            let by_fd = |value: &[u8]| sockopt_set(fd, SOL_SOCKET, SO_ATTACH_REUSEPORT_EBPF, value);
            if (by_fd(&[0xff; 4])?, by_fd(&[0; 8])?) != (EBADF, EINVAL) {
                return Err("SO_ATTACH_REUSEPORT_EBPF takes what is no program");
            }
            let mut value = [0u8; 4];
            if sockopt_get(fd, SOL_SOCKET, SO_ATTACH_REUSEPORT_CBPF, &mut value)?.0 != ENOPROTOOPT {
                return Err("SO_ATTACH_REUSEPORT_CBPF can be read");
            }
            // One that got its port without the option is in no group.
            let late = bound(at, kind, PORT)?;
            if kind == SOCK_STREAM && call(Syscall::SocketListen.raw(), a1(late, 8)) != Some(0) {
                return Err("listen failed");
            }
            if sockopt_set_int(late, SOL_SOCKET, so::SO_REUSEPORT, 1)? != 0
                || attach(late, &accept_all)? != EINVAL
            {
                return Err("a socket in no group takes a program");
            }
            if sockopt_set_int(fd, SOL_SOCKET, SO_LOCK_FILTER, 1)? != 0
                || (attach(fd, &accept_all)?, detach(fd)?) != (EPERM, EPERM)
            {
                return Err("SO_LOCK_FILTER does not keep programs off");
            }
            sockopt_close(&[fd, late]);
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi/dual-stack", smoke_abi_reuseport_program_errnos);

/// `inet_lhash2_lookup`: the first group that the lookup comes to takes the
/// connection, the newest socket first, though another one is bound to the very
/// device. An AF_INET6 one goes to the end.
fn smoke_abi_reuseport_newest_group_goes_first() -> TestResult {
    const PORT: u16 = 46_252;
    const LO: i32 = 1;
    with_setup(|| {
        for kind in KINDS {
            for (at, first) in [(At::Inet(LOOP4), 1), (At::Inet6(LOOP6), 0)] {
                for devices in [[LO, 0], [0, LO]] {
                    let a = member(at, kind, PORT, devices[0])?;
                    let b = member(at, kind, PORT, devices[1])?;
                    if taker(&[a, b], kind, at, PORT, b"x")? != first {
                        return Err("the group that is found first did not get it");
                    }
                    sockopt_close(&[a, b]);
                }
            }
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/dual-stack",
    smoke_abi_reuseport_newest_group_goes_first
);

/// `reuseport_select_sock_by_hash`, `compute_score`: a socket whose
/// SO_INCOMING_CPU is the CPU that a packet comes in on goes first.
fn smoke_abi_incoming_cpu_goes_first() -> TestResult {
    const PORT: u16 = 46_253;
    with_setup(|| {
        for kind in KINDS {
            for at in PLACES {
                let sockets = [member(at, kind, PORT, 0)?, member(at, kind, PORT, 0)?];
                for number in [0, 1, 0, 1] {
                    let here = narf_lib::percpu::current_cpu() as i32;
                    let cpus = [here, here + 1];
                    for (fd, cpu) in sockets.iter().zip([cpus[number], cpus[1 - number]]) {
                        if sockopt_set_int(*fd, SOL_SOCKET, so::SO_INCOMING_CPU, cpu)? != 0 {
                            return Err("SO_INCOMING_CPU failed");
                        }
                    }
                    let got = taker(&sockets, kind, at, PORT, b"x")?;
                    if got != number && here == narf_lib::percpu::current_cpu() as i32 {
                        return Err("the socket of this CPU did not go first");
                    }
                }
                sockopt_close(&sockets);
            }
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi/dual-stack", smoke_abi_incoming_cpu_goes_first);

/// `sk_incoming_cpu_update`: SO_INCOMING_CPU of a socket that has a peer is the CPU of
/// the last packet that came, whatever was set before it. That of one without a peer
/// stays as it is.
fn smoke_abi_incoming_cpu_is_that_of_the_last_packet() -> TestResult {
    const PORT: u16 = 46_450;
    /// No machine of the tests has this CPU.
    const SET: i32 = 30_000;
    let get = |fd: u64| sockopt_get_int(fd, SOL_SOCKET, so::SO_INCOMING_CPU);
    let set = |fd: u64| match sockopt_set_int(fd, SOL_SOCKET, so::SO_INCOMING_CPU, SET)? {
        0 if get(fd)? == SET => Ok(()),
        _ => Err("SO_INCOMING_CPU cannot be set"),
    };
    let sends = |fd: u64| match send_to(fd, b"x", &[], &[]) {
        Some(1) => Ok(()),
        _ => Err("send failed"),
    };
    with_setup(|| {
        for at in PLACES {
            let listener = listening(at, PORT)?;
            let client = socket_for(at, SOCK_STREAM)?;
            if get(client)? != -1 || connect_at(client, at, PORT) != Some(0) {
                return Err("a new socket has a CPU, or connect failed");
            }
            let (conn, _) = accept(listener)?;
            if ![client, conn]
                .into_iter()
                .all(|fd| get(fd).is_ok_and(|cpu| (0..SET).contains(&cpu)))
            {
                return Err("the ends of a connection do not know their CPU");
            }
            set(conn)?;
            sends(client)?;
            if !(0..SET).contains(&get(conn)?) {
                return Err("data on a connection did not say its CPU");
            }
            sockopt_close(&[client, conn, listener]);

            let server = bound(at, SOCK_DGRAM, PORT)?;
            let client = socket_for(at, SOCK_DGRAM)?;
            if connect_at(client, at, PORT) != Some(0) {
                return Err("connect failed");
            }
            set(server)?;
            sends(client)?;
            if get(server)? != SET {
                return Err("a datagram changed the CPU of a socket without a peer");
            }
            sockopt_close(&[client, server]);

            let (one, other) = (
                bound(at, SOCK_DGRAM, PORT)?,
                bound(at, SOCK_DGRAM, PORT + 1)?,
            );
            if connect_at(one, at, PORT + 1) != Some(0) || connect_at(other, at, PORT) != Some(0) {
                return Err("connect failed");
            }
            set(other)?;
            sends(one)?;
            if !(0..SET).contains(&get(other)?) {
                return Err("a datagram did not say its CPU to a socket with a peer");
            }
            sockopt_close(&[one, other]);
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/dual-stack",
    smoke_abi_incoming_cpu_is_that_of_the_last_packet
);
