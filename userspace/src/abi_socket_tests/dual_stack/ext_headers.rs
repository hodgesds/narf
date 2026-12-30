// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Related Linux source: net/ipv6/ipv6_sockglue.c (ipv6_set_opt_hdr, ipv6_update_options,
// ipv6_getsockopt_sticky), net/ipv6/tcp_ipv6.c (tcp_v6_connect, tcp_v6_send_synack,
// tcp_v6_syn_recv_sock), net/ipv6/ip6_output.c (ip6_xmit) of v7.4.
// Linux kernel credits: see LICENSES.md.

//! The extension headers of stream sockets: they are in every segment, take room from its
//! data, and go to the sockets that a listener accepts.

use super::send_messages::{by_way_of, left6, one_left6, with_nic6, NIC6, NODE6, PADDED, PEER6};
use super::*;

const TCP_MAXSEG: u64 = 2;
const IPV6_2292PKTOPTIONS: u64 = 6;
const IPV6_HOPOPTS: u64 = 54;
const IPV6_RTHDRDSTOPTS: u64 = 55;
const IPV6_RTHDR: u64 = 57;
const IPV6_DSTOPTS: u64 = 59;
const TCP: u8 = 6;
const ROUTING: u8 = 43;
const DESTINATION: u8 = 60;
const SYN: u8 = 2;
const RST: u8 = 4;
const ACK: u8 = 16;
/// What a peer without the MSS option takes (`tcp_v6_connect`, `mss_clamp`).
const LEAST_MSS: i32 = 1280 - 60;

fn set(fd: u64, name: u64, value: &[u8]) -> Result<(), &'static str> {
    match sockopt_set(fd, so::IPPROTO_IPV6, name, value)? {
        0 => Ok(()),
        _ => Err("an option for extension headers was refused"),
    }
}

fn get(fd: u64, name: u64) -> Result<Vec<u8>, &'static str> {
    let mut value = [0u8; 64];
    match sockopt_get(fd, so::IPPROTO_IPV6, name, &mut value)? {
        (0, len) => Ok(value[..len as usize].to_vec()),
        _ => Err("an option for extension headers does not read back"),
    }
}

fn mss(fd: u64) -> Result<i32, &'static str> {
    sockopt_get_int(fd, IPPROTO_TCP, TCP_MAXSEG)
}

fn send(fd: u64, data: &[u8]) -> Result<(), &'static str> {
    let args = a3(fd, data.as_ptr() as u64, data.len() as u64, 0);
    match call(Syscall::SocketSend.raw(), args) {
        Some(n) if n == data.len() as i64 => Ok(()),
        _ => Err("send failed"),
    }
}

/// `header` in front of a header of protocol `next`.
fn before(next: u8, header: &[u8]) -> Vec<u8> {
    let mut header = header.to_vec();
    header[0] = next;
    header
}

/// The segment in `packet` from [`NIC6`] to [`PEER6`], whose IPv6 header names `first_hop`
/// and the protocol `first`, with `headers` behind it.
fn segment_behind<'a>(
    packet: &'a [u8],
    first_hop: [u8; 16],
    first: u8,
    headers: &[u8],
) -> Result<&'a [u8], &'static str> {
    if packet[6] != first || packet[24..40] != first_hop || !packet[40..].starts_with(headers) {
        return Err("a segment does not have the extension headers of its socket");
    }
    if usize::from(u16::from_be_bytes([packet[4], packet[5]])) != packet.len() - 40 {
        return Err("the length of a packet does not count its extension headers");
    }
    let segment = &packet[40 + headers.len()..];
    // It is for the final destination.
    if narf_net::pkt_ipv6::pseudo_checksum(NIC6, PEER6, TCP, segment) != 0 {
        return Err("the checksum of a segment with extension headers is wrong");
    }
    Ok(segment)
}

/// A segment from [`PEER6`] arrives.
fn arrive(ports: (u16, u16), seq: u32, ack: u32, flags: u8) {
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
    header.checksum = narf_net::pkt_ipv6::pseudo_checksum(PEER6, NIC6, TCP, &header.encode());
    let segment = header.encode();
    let mut packet = Vec::from([0x60, 0, 0, 0, 0, segment.len() as u8, TCP, 64]);
    packet.extend_from_slice(&PEER6);
    packet.extend_from_slice(&NIC6);
    packet.extend_from_slice(&segment);
    let _ = narf_net::ipv6_stack::rx_frame(NIC, &packet);
}

fn of_a_listener() -> Result<(), &'static str> {
    const PORT: u16 = 46_356;
    let ports = (712, PORT);
    let listener = listening(At::Inet6(NIC6), PORT)?;
    set(listener, IPV6_HOPOPTS, &PADDED)?;
    set(listener, IPV6_DSTOPTS, &PADDED)?;
    let both = [before(DESTINATION, &PADDED), before(TCP, &PADDED)].concat();
    let _ = left6();
    arrive(ports, 100, 0, SYN);
    let answer = one_left6()?;
    let synack = segment_behind(&answer, PEER6, 0, &both)?;
    if synack[13] != SYN | ACK {
        return Err("the answer to a SYN is no SYN-ACK");
    }
    let iss = u32::from_be_bytes([synack[4], synack[5], synack[6], synack[7]]);
    arrive(ports, 101, iss.wrapping_add(1), ACK);
    let (conn, _) = accept(listener)?;
    if get(conn, IPV6_HOPOPTS)? != PADDED || get(conn, IPV6_DSTOPTS)? != PADDED {
        return Err("an accepted socket does not have the headers of its listener");
    }
    if mss(conn)? != LEAST_MSS - 16 {
        return Err("the headers take no room from the data of a segment");
    }
    let _ = left6();
    send(conn, b"data")?;
    if !segment_behind(&one_left6()?, PEER6, 0, &both)?.ends_with(b"data") {
        return Err("the data is not behind the headers");
    }

    // Taken away again, one after the other. What the last one took stays taken.
    let acked = |sent: u32| arrive(ports, 101, iss.wrapping_add(1 + sent), ACK);
    acked(4);
    set(conn, IPV6_HOPOPTS, &[])?;
    let one = before(TCP, &PADDED);
    send(conn, b"data")?;
    segment_behind(&one_left6()?, PEER6, DESTINATION, &one)?;
    if mss(conn)? != LEAST_MSS - 8 {
        return Err("a header that is gone still takes room");
    }
    acked(8);
    set(conn, IPV6_DSTOPTS, &[])?;
    send(conn, b"data")?;
    segment_behind(&one_left6()?, PEER6, TCP, &[])?;
    if mss(conn)? != LEAST_MSS - 8 || !get(conn, IPV6_DSTOPTS)?.is_empty() {
        return Err("the last header is not taken away as Linux does it");
    }
    if get(listener, IPV6_DSTOPTS)? != PADDED {
        return Err("the headers of an accepted socket are those of its listener");
    }
    arrive(ports, 101, 0, RST);
    sockopt_close(&[conn, listener]);
    Ok(())
}

/// `tcp_v6_send_synack`, `tcp_v6_syn_recv_sock`, `ipv6_update_options`: the SYN-ACK of a
/// listener and the segments of what it accepts have its extension headers, until the
/// accepted socket has others.
fn smoke_abi_extension_headers_of_a_listener() -> TestResult {
    with_nic6(of_a_listener)
}
kernel_test_in!(
    "syscall_abi/ext-headers",
    smoke_abi_extension_headers_of_a_listener
);

fn of_a_connect() -> Result<(), &'static str> {
    const PORT: u16 = 46_357;
    let client = bound(At::Inet6(NIC6), SOCK_STREAM, PORT)?;
    // One control message of RFC 2292, which gives the options for every hop.
    let mut message = Vec::from(24u64.to_ne_bytes());
    message.extend_from_slice(&41i32.to_ne_bytes());
    message.extend_from_slice(&(IPV6_HOPOPTS as i32).to_ne_bytes());
    message.extend_from_slice(&PADDED);
    set(client, IPV6_2292PKTOPTIONS, &message)?;
    set(client, IPV6_RTHDRDSTOPTS, &PADDED)?;
    set(client, IPV6_RTHDR, &by_way_of(NODE6))?;
    let _ = left6();
    if connect_at(client, At::Inet6(PEER6), 80) != Some(EINPROGRESS) {
        return Err("connect with extension headers failed");
    }
    let all = [
        before(DESTINATION, &PADDED),
        before(ROUTING, &PADDED),
        before(TCP, &by_way_of(PEER6)),
    ];
    let packet = one_left6()?;
    if segment_behind(&packet, NODE6, 0, &all.concat())?[13] & (SYN | ACK) != SYN {
        return Err("connect does not begin with a SYN");
    }
    if get(client, IPV6_RTHDR)? != by_way_of(NODE6) {
        return Err("the routing header does not read back as it was set");
    }
    // None at all, by the option of RFC 2292.
    set(client, IPV6_2292PKTOPTIONS, &[])?;
    if !get(client, IPV6_RTHDR)?.is_empty() || !get(client, IPV6_HOPOPTS)?.is_empty() {
        return Err("IPV6_2292PKTOPTIONS without messages leaves headers");
    }
    if sockopt_set(
        client,
        so::IPPROTO_IPV6,
        IPV6_2292PKTOPTIONS,
        &message[..20],
    )? != EINVAL
    {
        return Err("a control message that is cut off is not EINVAL");
    }
    sockopt_close(&[client]);
    Ok(())
}

/// `tcp_v6_connect`: a SYN has the extension headers of its socket, and goes to the node
/// that a routing header names.
fn smoke_abi_extension_headers_of_a_connect() -> TestResult {
    with_nic6(of_a_connect)
}
kernel_test_in!(
    "syscall_abi/ext-headers",
    smoke_abi_extension_headers_of_a_connect
);

/// The same between two sockets of this host: the headers of each side take room from its
/// own data, and a header that the receiver does not take keeps the connection from
/// opening.
fn smoke_abi_extension_headers_within_the_host() -> TestResult {
    const PORT: u16 = 46_358;
    /// An option that nobody knows, which has the packet dropped (`ip6_tlvopt_unknown`).
    const DROPPED: [u8; 8] = [0, 0, 0x5e, 4, 0, 0, 0, 0];
    with_setup(|| {
        let listener = listening(At::Inet6(LOOP6), PORT)?;
        let client = socket_for(At::Inet6(LOOP6), SOCK_STREAM)?;
        if sockopt_set_int(client, IPPROTO_TCP, TCP_MAXSEG, 1000)? != 0 {
            return Err("TCP_MAXSEG was refused");
        }
        set(client, IPV6_DSTOPTS, &PADDED)?;
        if connect_at(client, At::Inet6(LOOP6), PORT) != Some(0) {
            return Err("connect within the host failed");
        }
        let (conn, _) = accept(listener)?;
        // Without the 12 bytes of timestamps.
        if (mss(client)?, mss(conn)?) != (980, 988) {
            return Err("the headers of one side do not take room from its data alone");
        }
        if !get(conn, IPV6_DSTOPTS)?.is_empty() {
            return Err("an accepted socket has the headers of its peer");
        }
        set(conn, IPV6_HOPOPTS, &PADDED)?;
        if mss(conn)? != 980 {
            return Err("a header of an open connection takes no room");
        }
        let lost = socket_for(At::Inet6(LOOP6), SOCK_STREAM)?;
        set(lost, IPV6_DSTOPTS, &DROPPED)?;
        if connect_at(lost, At::Inet6(LOOP6), PORT) != Some(EINPROGRESS) {
            return Err("a SYN that this host drops opened a connection");
        }
        sockopt_close(&[lost, conn, client, listener]);
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/ext-headers",
    smoke_abi_extension_headers_within_the_host
);
