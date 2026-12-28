// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Related Linux source: net/ipv4/ip_output.c (__ip_queue_xmit,
// ip_build_and_send_pkt), net/ipv4/tcp_ipv4.c (tcp_v4_send_reset,
// tcp_v4_reqsk_send_ack, tcp_v4_syn_recv_sock, tcp_v4_rcv).
// Linux kernel credits: see LICENSES.md.

//! The IPv4 headers of TCP segments: `IP_TTL`, `IP_TOS`, `IP_MTU_DISCOVER`,
//! `IP_MINTTL` and `net.ipv4.tcp_reflect_tos`; and `net.ipv4.tcp_fwmark_accept`.

use super::*;
use narf_net::tcp::ip_fields::Arrived;

const IP_TOS: u64 = 1;
const IP_MINTTL: u64 = 21;
const SYN: u8 = 2;
const RST: u8 = 4;
const ACK: u8 = 16;

/// A segment that left: what its IP header says, its flags and its number.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Left {
    tos: u8,
    ttl: u8,
    /// Don't Fragment.
    whole: bool,
    id: u16,
    flags: u8,
    seq: u32,
}

/// The segments to [`PEER`] that left since the last call, `Err` if the checksum of
/// an IP header is wrong.
fn left() -> Result<Vec<Left>, &'static str> {
    let frames = core::mem::take(&mut *TX.lock());
    let mut segments = Vec::new();
    for f in &frames {
        if f.len() < 54 || f[12..14] != [8, 0] || f[23] != 6 || f[30..34] != PEER {
            continue;
        }
        if narf_net::pkt::ip_checksum(&f[14..34]) != 0 {
            return Err("the checksum of an IP header is wrong");
        }
        segments.push(Left {
            tos: f[15],
            ttl: f[22],
            whole: f[20] & 0x40 != 0,
            id: u16::from_be_bytes([f[18], f[19]]),
            flags: f[47],
            seq: u32::from_be_bytes([f[38], f[39], f[40], f[41]]),
        });
    }
    Ok(segments)
}

/// The one segment that left since the last call.
fn one_left() -> Result<Left, &'static str> {
    match left()?.as_slice() {
        [segment] => Ok(*segment),
        [] => Err("no segment left"),
        _ => Err("more than one segment left"),
    }
}

/// A segment from [`PEER`] arrives with the type of service `tos` and the TTL `ttl`.
fn arrive(ports: (u16, u16), seq: u32, ack: u32, flags: u8, data: &[u8], (tos, ttl): (u8, u8)) {
    let rx = Arrived {
        ttl,
        tos,
        ..Arrived::on(0)
    };
    arrive_as(ports, seq, ack, flags, data, rx);
}

/// A segment from [`PEER`] arrives as `rx` says.
fn arrive_as(ports: (u16, u16), seq: u32, ack: u32, flags: u8, data: &[u8], rx: Arrived) {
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
    let mut segment = header.encode();
    segment.extend_from_slice(data);
    header.checksum = narf_net::pkt_tcp::ipv4_pseudo_checksum(PEER, NIC_ADDR, &segment);
    let mut segment = header.encode();
    segment.extend_from_slice(data);
    narf_net::tcp::core::handle_segment_from(0, PEER, NIC_ADDR, &segment, rx);
}

fn set_ip(fd: u64, name: u64, value: i32) -> Result<(), &'static str> {
    match sockopt_set_int(fd, so::IPPROTO_IP, name, value)? {
        0 => Ok(()),
        _ => Err("an option of IPPROTO_IP was refused"),
    }
}

fn get_ip(fd: u64, name: u64) -> Result<i32, &'static str> {
    sockopt_get_int(fd, so::IPPROTO_IP, name)
}

fn send4(fd: u64) -> Result<(), &'static str> {
    let args = a3(fd, b"data".as_ptr() as u64, 4, 0);
    match call(Syscall::SocketSend.raw(), args) {
        Some(4) => Ok(()),
        _ => Err("send failed"),
    }
}

/// `__ip_queue_xmit`: the segments of a connection have IP_TTL and IP_TOS, set before
/// the connect or after, are numbered one after another, and may be fragmented with
/// `IP_PMTUDISC_DONT` alone. A stream socket keeps its ECN bits out of IP_TOS.
fn connection_has_the_sockets_header() -> Result<(), &'static str> {
    const PORT: u16 = 46_250;
    const IP_PMTUDISC_DONT: i32 = 0;
    let ports = (80, PORT);
    let fd = bound(At::Inet(NIC_ADDR), SOCK_STREAM, PORT)?;
    set_ip(fd, so::IP_TTL, 42)?;
    set_ip(fd, IP_TOS, 0xbb)?;
    if get_ip(fd, IP_TOS)? != 0xb8 {
        return Err("IP_TOS set the ECN bits of a stream socket");
    }
    let _ = left()?;
    if connect_at(fd, At::Inet(PEER), 80) != Some(EINPROGRESS) {
        return Err("connect failed");
    }
    let syn = one_left()?;
    if (syn.flags, syn.tos, syn.ttl, syn.whole) != (SYN, 0xb8, 42, true) {
        return Err("the SYN does not have IP_TOS and IP_TTL");
    }
    let iss = syn.seq;
    arrive(ports, 500, iss.wrapping_add(1), SYN | ACK, &[], (0, 64));
    let ack = one_left()?;
    if (ack.flags, ack.tos, ack.ttl, ack.whole) != (ACK, 0xb8, 42, true) {
        return Err("an ACK does not have IP_TOS and IP_TTL");
    }
    if ack.id != syn.id.wrapping_add(1) {
        return Err("the segments are not numbered one after another");
    }
    set_ip(fd, so::IP_TTL, -1)?;
    set_ip(fd, IP_TOS, 0x28)?;
    set_ip(fd, so::IP_MTU_DISCOVER, IP_PMTUDISC_DONT)?;
    if get_ip(fd, so::IP_TTL)? != 64 {
        return Err("IP_TTL of -1 is not net.ipv4.ip_default_ttl");
    }
    send4(fd)?;
    let data = one_left()?;
    if (data.tos, data.ttl, data.whole) != (0x28, 64, false) {
        return Err("options set on a connection do not count for its next segment");
    }
    if data.id != ack.id.wrapping_add(1) {
        return Err("a segment that may be fragmented has no number of its own");
    }
    arrive(ports, 501, 0, RST, &[], (0, 64));
    sockopt_close(&[fd]);
    Ok(())
}
fn smoke_abi_tcp_segments_have_the_sockets_header() -> TestResult {
    with_nic(connection_has_the_sockets_header)
}
kernel_test_in!(
    "syscall_abi/tcp-header",
    smoke_abi_tcp_segments_have_the_sockets_header
);

/// `tcp_v4_send_synack`: a SYN-ACK has the TTL and the type of service of the
/// listener, an accepted socket has them too. What is answered for a connection that
/// is not there yet, or not at all, has the type of service of the segment, without
/// the ECN bits, and `net.ipv4.ip_default_ttl` (`tcp_v4_reqsk_send_ack`,
/// `tcp_v4_send_reset`).
fn listener_answers_with_its_header() -> Result<(), &'static str> {
    const PORT: u16 = 46_252;
    let ports = (702, PORT);
    let fd = bound(At::Inet6(ANY6), SOCK_STREAM, PORT)?;
    set_ip(fd, so::IP_TTL, 43)?;
    set_ip(fd, IP_TOS, 0x28)?;
    if call(Syscall::SocketListen.raw(), a1(fd, 4)) != Some(0) {
        return Err("listen failed");
    }
    let _ = left()?;
    let marked = (0x13, 60);
    arrive(ports, 100, 0, SYN, &[], marked);
    let synack = one_left()?;
    if (synack.flags, synack.tos, synack.ttl) != (SYN | ACK, 0x28, 43) {
        return Err("a SYN-ACK does not have the header of its listener");
    }
    if (synack.whole, synack.id) != (true, 0) {
        return Err("a SYN-ACK may be fragmented or has a number");
    }
    let next = synack.seq.wrapping_add(1);
    let expected = |segment: Left, flags: u8| {
        segment.flags & (RST | ACK) == flags
            && (segment.tos, segment.ttl, segment.whole, segment.id) == (0x10, 64, true, 0)
    };
    // Out of the window, then with another acknowledgement than of the SYN-ACK.
    arrive(ports, 0x4000_0000, next, ACK, &[], marked);
    if !expected(one_left()?, ACK) {
        return Err("the ACK for a request does not have the header of an answer");
    }
    arrive(ports, 101, next.wrapping_add(9), ACK, &[], marked);
    if !expected(one_left()?, RST) {
        return Err("the reset for a request does not have the header of an answer");
    }
    arrive((702, PORT + 1), 100, 0, SYN, &[], marked);
    if !expected(one_left()?, RST | ACK) {
        return Err("the reset of a closed port does not have the header of an answer");
    }
    arrive(ports, 101, next, ACK, &[], marked);
    let (conn, _) = accept(fd)?;
    if (get_ip(conn, so::IP_TTL)?, get_ip(conn, IP_TOS)?) != (43, 0x28) {
        return Err("an accepted socket does not have the options of its listener");
    }
    let _ = left()?;
    send4(conn)?;
    let data = one_left()?;
    if (data.tos, data.ttl) != (0x28, 43) {
        return Err("an accepted connection does not send with its options");
    }
    arrive(ports, 101, 0, RST, &[], marked);
    sockopt_close(&[conn, fd]);
    Ok(())
}
fn smoke_abi_tcp_listener_answers_with_its_header() -> TestResult {
    with_nic(listener_answers_with_its_header)
}
kernel_test_in!(
    "syscall_abi/tcp-header",
    smoke_abi_tcp_listener_answers_with_its_header
);

/// `net.ipv4.tcp_reflect_tos`: with 1 the SYN-ACK and the connection have the type of
/// service of the SYN, without the ECN bits, also within the host.
fn reflect_tos() -> Result<(), &'static str> {
    const PORT: u16 = 46_254;
    let ports = (703, PORT);
    let listener = listening(At::Inet([0; 4]), PORT)?;
    let _ = left()?;
    arrive(ports, 100, 0, SYN, &[], (0x4b, 64));
    let synack = one_left()?;
    if synack.tos != 0x48 {
        return Err("tcp_reflect_tos does not make the SYN-ACK have the TOS of the SYN");
    }
    let next = synack.seq.wrapping_add(1);
    arrive(ports, 101, next, ACK, &[], (0, 64));
    let (conn, _) = accept(listener)?;
    let client = socket_for(At::Inet(LOOP4), SOCK_STREAM)?;
    set_ip(client, IP_TOS, 0x20)?;
    if connect_at(client, At::Inet(LOOP4), PORT) != Some(0) {
        return Err("connect within the host failed");
    }
    let (inner, _) = accept(listener)?;
    if (get_ip(conn, IP_TOS)?, get_ip(inner, IP_TOS)?) != (0x48, 0x20) {
        return Err("tcp_reflect_tos does not make the connection have the TOS of the SYN");
    }
    arrive(ports, 101, 0, RST, &[], (0, 64));
    sockopt_close(&[client, inner, conn, listener]);
    Ok(())
}
fn smoke_abi_tcp_reflect_tos() -> TestResult {
    use narf_net::ip_sysctl::{store, Key};
    with_nic(|| {
        store(0, Key::TcpReflectTos, "1").map_err(|_| "tcp_reflect_tos refused 1")?;
        let result = reflect_tos();
        store(0, Key::TcpReflectTos, "0").map_err(|_| "tcp_reflect_tos refused 0")?;
        if store(0, Key::TcpReflectTos, "2").is_ok() {
            return Err("tcp_reflect_tos took 2");
        }
        result
    })
}
kernel_test_in!("syscall_abi/tcp-header", smoke_abi_tcp_reflect_tos);

/// The marks of two connections to a listener with the mark `own`, whose SYN have the mark
/// `syn`: one from [`PEER`] and one within the host.
fn accepted_marks(port: u16, own: i32, syn: i32) -> Result<[i32; 2], &'static str> {
    let ports = (704, port);
    let set = |fd: u64, mark: i32| -> Result<(), &'static str> {
        match sockopt_set_int(fd, SOL_SOCKET, so::SO_MARK, mark)? {
            0 => Ok(()),
            _ => Err("SO_MARK was refused"),
        }
    };
    let get = |fd: u64| sockopt_get_int(fd, SOL_SOCKET, so::SO_MARK);
    let listener = listening(At::Inet([0; 4]), port)?;
    set(listener, own)?;
    let _ = left()?;
    let marked = Arrived {
        mark: syn as u32,
        ..Arrived::on(0)
    };
    arrive_as(ports, 100, 0, SYN, &[], marked);
    let next = one_left()?.seq.wrapping_add(1);
    arrive(ports, 101, next, ACK, &[], (0, 64));
    let (conn, _) = accept(listener)?;
    let client = socket_for(At::Inet(LOOP4), SOCK_STREAM)?;
    set(client, syn)?;
    if connect_at(client, At::Inet(LOOP4), port) != Some(0) {
        return Err("connect within the host failed");
    }
    let (inner, _) = accept(listener)?;
    let marks = [get(conn)?, get(inner)?];
    if get(listener)? != own {
        return Err("a connection changed the mark of its listener");
    }
    arrive(ports, 101, 0, RST, &[], (0, 64));
    sockopt_close(&[client, inner, conn, listener]);
    Ok(marks)
}

/// `inet_request_mark`: with `net.ipv4.tcp_fwmark_accept` a connection to a listener
/// without a mark has the mark of its SYN, and else that of its listener.
fn smoke_abi_tcp_fwmark_accept() -> TestResult {
    const PORT: u16 = 46_310;
    with_nic(|| {
        let sysctl = &narf_lib::sysctl::tcp::INITIAL.fwmark_accept;
        let unmarked = accepted_marks(PORT, 0, 42);
        sysctl.set(1);
        let marked = accepted_marks(PORT + 1, 0, 42);
        let own = accepted_marks(PORT + 2, 7, 42);
        sysctl.set(0);
        if unmarked? != [0; 2] {
            return Err("a connection has the mark of its SYN without the sysctl");
        }
        if marked? != [42; 2] {
            return Err("tcp_fwmark_accept does not give a connection the mark of its SYN");
        }
        if own? != [7; 2] {
            return Err("tcp_fwmark_accept overrides the mark of the listener");
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi/tcp-header", smoke_abi_tcp_fwmark_accept);

/// `ip4_min_ttl` in `tcp_v4_rcv`: a listener and a connection with IP_MINTTL drop what
/// arrives with a lower TTL, from another host and from this one, and count it
/// (`TCPMinTTLDrop`).
fn min_ttl() -> Result<(), &'static str> {
    use narf_net::tcp::mib::{get, Mib};
    const PORT: u16 = 46_256;
    let ports = (704, PORT);
    let (near, far) = ((0, 255), (0, 254));
    let dropped = || get(0, Mib::MinTtlDrop);
    let fd = bound(At::Inet([0; 4]), SOCK_STREAM, PORT)?;
    set_ip(fd, IP_MINTTL, 255)?;
    if call(Syscall::SocketListen.raw(), a1(fd, 4)) != Some(0) {
        return Err("listen failed");
    }
    let _ = left()?;
    let before = dropped();
    arrive(ports, 100, 0, SYN, &[], far);
    if !left()?.is_empty() || dropped() != before + 1 {
        return Err("a listener with IP_MINTTL answered a SYN from afar");
    }
    arrive(ports, 100, 0, SYN, &[], near);
    let next = one_left()?.seq.wrapping_add(1);
    arrive(ports, 101, next, ACK, &[], near);
    let (conn, _) = accept(fd)?;
    let mut buf = [0u8; 8];
    arrive(ports, 101, next, ACK, b"far", far);
    if sockopt_recv_nb(conn, &mut buf) != Some(EAGAIN) || dropped() != before + 2 {
        return Err("a connection with IP_MINTTL took data from afar");
    }
    arrive(ports, 101, next, ACK, b"near", near);
    if sockopt_recv_nb(conn, &mut buf) != Some(4) {
        return Err("a connection with IP_MINTTL lost data from its neighbour");
    }
    arrive(ports, 105, 0, RST, &[], near);
    // Within the host: with the TTL of 64 nobody hears the client.
    let client = socket_for(At::Inet(LOOP4), SOCK_STREAM)?;
    if connect_at(client, At::Inet(LOOP4), PORT) != Some(EINPROGRESS) || accept(fd).is_ok() {
        return Err("a listener with IP_MINTTL took a connection of this host with less");
    }
    sockopt_close(&[client]);
    let client = socket_for(At::Inet(LOOP4), SOCK_STREAM)?;
    set_ip(client, so::IP_TTL, 255)?;
    if connect_at(client, At::Inet(LOOP4), PORT) != Some(0) {
        return Err("a client with IP_TTL 255 did not reach a listener with IP_MINTTL");
    }
    let (inner, _) = accept(fd)?;
    sockopt_close(&[client, inner, conn, fd]);
    let _ = left()?;
    Ok(())
}
fn smoke_abi_tcp_min_ttl() -> TestResult {
    with_nic(min_ttl)
}
kernel_test_in!("syscall_abi/tcp-header", smoke_abi_tcp_min_ttl);

/// `tcp_send_synack`: where both ends connect to each other, the SYN-ACK is a segment of
/// the connection like any other, with the socket's header and a number of its own.
fn both_connect() -> Result<(), &'static str> {
    const PORT: u16 = 46_257;
    let ports = (80, PORT);
    let fd = bound(At::Inet(NIC_ADDR), SOCK_STREAM, PORT)?;
    set_ip(fd, so::IP_TTL, 42)?;
    let _ = left()?;
    if connect_at(fd, At::Inet(PEER), 80) != Some(EINPROGRESS) {
        return Err("connect failed");
    }
    let syn = one_left()?;
    arrive(ports, 500, 0, SYN, &[], (0, 64));
    let answer = one_left()?;
    if (answer.flags, answer.ttl, answer.whole) != (SYN | ACK, 42, true) {
        return Err("a SYN from the peer is not answered with a SYN-ACK of the socket");
    }
    if answer.id != syn.id.wrapping_add(1) {
        return Err("the SYN-ACK is not numbered after the SYN");
    }
    arrive(ports, 501, 0, RST, &[], (0, 64));
    sockopt_close(&[fd]);
    Ok(())
}
fn smoke_abi_tcp_both_connect() -> TestResult {
    with_nic(both_connect)
}
kernel_test_in!("syscall_abi/tcp-header", smoke_abi_tcp_both_connect);

const DEFAULT_TTL: &[u8] = b"/proc/sys/net/ipv4/ip_default_ttl\0";

/// What a write to `net.ipv4.ip_default_ttl` returns.
fn write_default_ttl(value: &str) -> Result<i64, &'static str> {
    let fd = call_open(DEFAULT_TTL.as_ptr() as u64, 1)
        .filter(|fd| *fd >= 0)
        .ok_or("cannot open ip_default_ttl")? as u64;
    let args = a2(fd, value.as_ptr() as u64, value.len() as u64);
    let written = call(Syscall::Write.raw(), args);
    sockopt_close(&[fd]);
    written.ok_or("the write to ip_default_ttl did not return")
}

fn default_ttl_shown() -> Result<Vec<u8>, &'static str> {
    let mut text = [0u8; 8];
    let len = crate::abi_proc2_tests::read_proc_file(DEFAULT_TTL, &mut text)?;
    Ok(text[..len].to_vec())
}

/// `ip4_dst_hoplimit`: `net.ipv4.ip_default_ttl`, 1 to 255, is the TTL of what a socket
/// without IP_TTL sends and of a reset that no socket sends.
fn default_ttl() -> Result<(), &'static str> {
    const PORT: u16 = 46_258;
    for wrong in ["0", "256", "-1", "x"] {
        if write_default_ttl(wrong)? != EINVAL {
            return Err("ip_default_ttl took what is no TTL");
        }
    }
    if write_default_ttl("99")? != 2 || default_ttl_shown()? != b"99\n" {
        return Err("ip_default_ttl does not show what was written");
    }
    let fd = bound(At::Inet(NIC_ADDR), SOCK_DGRAM, PORT)?;
    if get_ip(fd, so::IP_TTL)? != 99 {
        return Err("IP_TTL is not ip_default_ttl");
    }
    TX.lock().clear();
    if send_to(fd, b"data", &sockaddr(At::Inet(PEER), 53), &[]) != Some(4) {
        return Err("sendmsg failed");
    }
    let sent: Vec<u8> = TX.lock().iter().map(|frame| frame[22]).collect();
    if sent != [99] {
        return Err("a datagram does not have ip_default_ttl");
    }
    let _ = left()?;
    arrive((705, PORT), 100, 7, ACK, &[], (0, 64));
    let reset = one_left()?;
    if (reset.flags & RST, reset.ttl) != (RST, 99) {
        return Err("a reset for nobody does not have ip_default_ttl");
    }
    sockopt_close(&[fd]);
    Ok(())
}
fn smoke_abi_tcp_default_ttl() -> TestResult {
    with_nic(|| {
        let result = default_ttl();
        match write_default_ttl("64")? {
            2 => result,
            _ => Err("ip_default_ttl refused 64"),
        }
    })
}
kernel_test_in!("syscall_abi/tcp-header", smoke_abi_tcp_default_ttl);

/// `net->ipv4.sysctl_ip_default_ttl`: each network namespace has its own, and a new one
/// starts with 64.
#[cfg(feature = "container")]
fn smoke_abi_tcp_default_ttl_is_per_namespace() -> TestResult {
    use narf_net::ip_sysctl::{default_ttl, store_default_ttl};
    with_setup(|| {
        const CLONE_NEWNET: u64 = 0x4000_0000;
        write_default_ttl("77")?;
        let entered = call(Syscall::Unshare.raw(), a0(CLONE_NEWNET));
        let result = (|| {
            if entered != Some(0) {
                return Err("unshare(CLONE_NEWNET) failed");
            }
            let begins = |ttl: i32| -> Result<bool, &'static str> {
                let fd = sockopt_socket(AF_INET, SOCK_DGRAM)?;
                let got = get_ip(fd, so::IP_TTL)?;
                sockopt_close(&[fd]);
                Ok(got == ttl)
            };
            if default_ttl_shown()? != b"64\n" || !begins(64)? {
                return Err("a new namespace does not start with an ip_default_ttl of 64");
            }
            write_default_ttl("33")?;
            if default_ttl(0) != 77 {
                return Err("the write reached the initial namespace");
            }
            if default_ttl_shown()? != b"33\n" || !begins(33)? {
                return Err("the namespace's own value does not count");
            }
            Ok(())
        })();
        let _ = store_default_ttl(0, "64");
        result
    })
}
#[cfg(feature = "container")]
kernel_test_in!(
    "syscall_abi/tcp-header",
    smoke_abi_tcp_default_ttl_is_per_namespace
);
