// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Related Linux source: net/ipv4/udp.c (__udp4_lib_err), net/ipv4/tcp_ipv4.c
// (tcp_v4_mtu_reduced), net/ipv4/icmp.c (icmp_unreach), net/ipv4/ip_sockglue.c,
// net/ipv6/ipv6_sockglue.c.
// Linux kernel credits: see LICENSES.md.

//! The MTU of the way to a peer: `IP_MTU`, `IPV6_MTU`, `IPV6_PATHMTU`, and what
//! `IP_MTU_DISCOVER` makes of it.

use super::send_messages::{left6, one_left6, with_nic6, NIC6, PEER6};
use super::*;
use narf_net::ip_pmtu;
use narf_net::ip_sysctl::{store, Key};

const IP_MTU: u64 = 14;
const IPV6_MTU_DISCOVER: u64 = 23;
const IPV6_MTU: u64 = 24;
const IPV6_PATHMTU: u64 = 61;
const SO_ERROR: u64 = 4;
const EMSGSIZE: i32 = 90;
const ENOTCONN: i64 = -107;

const DONT: i32 = 0;
const WANT: i32 = 1;
const DO: i32 = 2;
const PROBE: i32 = 3;
const INTERFACE: i32 = 4;

/// A router on the way to [`PEER`].
const ROUTER: [u8; 4] = [192, 0, 2, 77];

/// The IPv4 packets to [`PEER`] that left since the last call.
fn left4() -> Vec<Vec<u8>> {
    let frames = core::mem::take(&mut *TX.lock());
    frames
        .iter()
        .filter(|f| f.len() >= 34 && f[12..14] == [8, 0] && f[30..34] == PEER)
        .map(|f| f[14..].to_vec())
        .collect()
}

/// [`ROUTER`] says that `packet` is too long for a link of `mtu`.
fn too_long(packet: &[u8], mtu: u16) {
    let mut body = Vec::from([3, 4, 0, 0, 0, 0]);
    body.extend_from_slice(&mtu.to_be_bytes());
    body.extend_from_slice(&packet[..28]);
    narf_net::icmp_sock::deliver_error_in(0, 0, ROUTER, 3, 4, &body);
}

fn whole(packet: &[u8]) -> bool {
    packet[6] & 0x40 != 0
}

fn mtu_of(fd: u64) -> Result<i32, &'static str> {
    sockopt_get_int(fd, so::IPPROTO_IP, IP_MTU)
}

fn discover(fd: u64, mode: i32) -> Result<(), &'static str> {
    match sockopt_set_int(fd, so::IPPROTO_IP, so::IP_MTU_DISCOVER, mode)? {
        0 => Ok(()),
        _ => Err("IP_MTU_DISCOVER was refused"),
    }
}

/// A datagram of 1400 bytes over the socket, and the packets that it left in.
fn send_long(fd: u64) -> Result<Vec<Vec<u8>>, &'static str> {
    let _ = left4();
    match send_to(fd, &[b'm'; 1400], &[], &[]) {
        Some(1400) => Ok(left4()),
        _ => Err("a datagram was refused"),
    }
}

fn connected4(port: u16) -> Result<u64, &'static str> {
    let fd = bound(At::Inet(NIC_ADDR), SOCK_DGRAM, port)?;
    match connect_at(fd, At::Inet(PEER), 53) {
        Some(0) => Ok(fd),
        _ => Err("connect failed"),
    }
}

/// `__udp4_lib_err` for "fragmentation needed": the way has the MTU that the router
/// says, by which a socket with `IP_PMTUDISC_WANT` cuts its datagrams, and `IP_MTU`
/// shows it.
fn datagrams_follow_the_way() -> Result<(), &'static str> {
    let fd = connected4(46_280)?;
    let first = send_long(fd)?;
    if first.len() != 1 || !whole(&first[0]) || mtu_of(fd)? != 1500 {
        return Err("a datagram that fits the device does not leave whole");
    }
    too_long(&first[0], 1000);
    if sockopt_get_int(fd, SOL_SOCKET, SO_ERROR)? != EMSGSIZE || mtu_of(fd)? != 1000 {
        return Err("the socket did not hear of the MTU of the way");
    }
    let cut = send_long(fd)?;
    if cut.len() != 2 || cut.iter().any(|f| f.len() > 1000 || whole(f)) {
        return Err("a datagram is not cut for the way");
    }
    // The device alone counts for these, and nothing is cut for DO.
    discover(fd, PROBE)?;
    if !matches!(send_long(fd)?.as_slice(), [one] if whole(one)) {
        return Err("IP_PMTUDISC_PROBE goes by the MTU of the way");
    }
    discover(fd, DO)?;
    if send_to(fd, &[b'm'; 1400], &[], &[]) != Some(EMSGSIZE_ERR) || !left4().is_empty() {
        return Err("IP_PMTUDISC_DO let a datagram out that the way does not take");
    }
    discover(fd, WANT)?;
    too_long(&first[0], 1200);
    let _ = sockopt_get_int(fd, SOL_SOCKET, SO_ERROR)?;
    if mtu_of(fd)? != 1000 {
        return Err("an error made the MTU of the way larger");
    }
    sockopt_close(&[fd]);
    Ok(())
}
fn smoke_abi_path_mtu_of_datagrams() -> TestResult {
    with_nic(|| {
        let result = datagrams_follow_the_way();
        ip_pmtu::__forget_for_test(0, PEER);
        result
    })
}
kernel_test_in!("syscall_abi/path-mtu", smoke_abi_path_mtu_of_datagrams);

/// `IP_MTU_DISCOVER` and `net.ipv4.ip_no_pmtu_disc` say who learns of the way, and who is
/// told. Less than `net.ipv4.route.min_pmtu` is not believed: then that is the MTU, and
/// the packets may be cut on their way.
fn who_learns() -> Result<(), &'static str> {
    let fd = connected4(46_281)?;
    let first = send_long(fd)?.remove(0);
    let after = |mode: i32, mtu: u16| -> Result<(i32, i32), &'static str> {
        ip_pmtu::__forget_for_test(0, PEER);
        discover(fd, mode)?;
        too_long(&first, mtu);
        Ok((sockopt_get_int(fd, SOL_SOCKET, SO_ERROR)?, mtu_of(fd)?))
    };
    if after(DONT, 900)? != (0, 900) {
        return Err("IP_PMTUDISC_DONT was told, or did not learn");
    }
    if after(INTERFACE, 900)? != (EMSGSIZE, 1500) {
        return Err("IP_PMTUDISC_INTERFACE learned of the way");
    }
    if after(WANT, 300)? != (EMSGSIZE, 552) {
        return Err("the MTU of the way is less than min_pmtu");
    }
    if send_to(fd, b"short", &[], &[]) != Some(5) || left4().iter().any(|f| whole(f)) {
        return Err("a packet of a way with a locked MTU may not be cut");
    }
    let sysctl = |value: &str| store(0, Key::NoPmtuDisc, value).map_err(|_| "ip_no_pmtu_disc");
    for (value, heard) in [("1", (EMSGSIZE, 552)), ("2", (0, 1500)), ("3", (0, 1500))] {
        sysctl(value)?;
        if after(WANT, 900)? != heard {
            return Err("ip_no_pmtu_disc does not say what an error is worth");
        }
    }
    let other = socket_for(At::Inet(PEER), SOCK_DGRAM)?;
    if sockopt_get_int(other, so::IPPROTO_IP, so::IP_MTU_DISCOVER)? != DONT {
        return Err("ip_no_pmtu_disc is not the mode of a new socket");
    }
    sockopt_close(&[fd, other]);
    Ok(())
}
fn smoke_abi_path_mtu_modes() -> TestResult {
    with_nic(|| {
        let result = who_learns();
        ip_pmtu::__forget_for_test(0, PEER);
        store(0, Key::NoPmtuDisc, "0").map_err(|_| "ip_no_pmtu_disc refused 0")?;
        result
    })
}
kernel_test_in!("syscall_abi/path-mtu", smoke_abi_path_mtu_modes);

const SYN_ACK: u8 = 18;
const ACK: u8 = 16;
const RST: u8 = 4;

/// A segment without data from port 80 of [`PEER`] to `port`; a SYN says that segments
/// may hold 1460 bytes.
fn segment4(port: u16, seq: u32, ack: u32, flags: u8) {
    let header = narf_net::pkt_tcp::TcpHeader {
        src_port: 80,
        dst_port: port,
        sequence: seq,
        acknowledgement: ack,
        header_len: 20,
        flags,
        window: 65535,
        ..Default::default()
    };
    let mut segment = Vec::from(&header.encode()[..]);
    if flags == SYN_ACK {
        segment[12] = 6 << 4;
        segment.extend_from_slice(&[2, 4, 5, 0xb4]);
    }
    let checksum = narf_net::pkt_tcp::ipv4_pseudo_checksum(PEER, NIC_ADDR, &segment);
    segment[16..18].copy_from_slice(&checksum.to_be_bytes());
    narf_net::tcp::core::handle_segment(PEER, NIC_ADDR, &segment);
}

/// The number of a segment and how much it holds.
fn part_of(packet: &[u8]) -> (u32, usize) {
    let seq = u32::from_be_bytes([packet[24], packet[25], packet[26], packet[27]]);
    (seq, packet.len() - 20 - usize::from(packet[32] >> 4) * 4)
}

/// `tcp_v4_mtu_reduced`: what was too long for the way is sent again at once in segments
/// that are not, and so is the data after it. An error about a segment that is not on its
/// way says nothing.
fn connection_follows_the_way() -> Result<(), &'static str> {
    const PORT: u16 = 46_282;
    let fd = bound(At::Inet(NIC_ADDR), SOCK_STREAM, PORT)?;
    if connect_at(fd, At::Inet(PEER), 80) != Some(EINPROGRESS) {
        return Err("connect failed");
    }
    let syn = left4().pop().ok_or("no SYN left")?;
    let next = part_of(&syn).0.wrapping_add(1);
    segment4(PORT, 500, next, SYN_ACK);
    let _ = left4();
    let data = [b'd'; 1460];
    let send = || {
        call(
            Syscall::SocketSend.raw(),
            a3(fd, data.as_ptr() as u64, 1460, 0),
        )
    };
    if send() != Some(1460) {
        return Err("send failed");
    }
    let sent = left4();
    if sent.len() != 1 || part_of(&sent[0]) != (next, 1460) || mtu_of(fd)? != 1500 {
        return Err("a segment does not fill the MTU of the device");
    }
    let mut stale = sent[0].clone();
    stale[24..28].copy_from_slice(&next.wrapping_sub(5000).to_be_bytes());
    too_long(&stale, 1000);
    if !left4().is_empty() || mtu_of(fd)? != 1500 {
        return Err("an error about no segment on its way counted");
    }
    too_long(&sent[0], 1000);
    let mut again: Vec<_> = left4().iter().map(|f| (part_of(f), whole(f))).collect();
    again.sort_unstable();
    if again != [((next, 960), true), ((next.wrapping_add(960), 500), true)] {
        return Err("the segment was not sent again in parts that the way takes");
    }
    if mtu_of(fd)? != 1000 {
        return Err("IP_MTU of a connection is not that of its way");
    }
    let after = next.wrapping_add(1460);
    segment4(PORT, 501, after, ACK);
    let _ = left4();
    if send() != Some(1460) {
        return Err("a second send failed");
    }
    if left4().iter().any(|f| f.len() > 1000) {
        return Err("a later segment is too long for the way");
    }
    segment4(PORT, 501, 0, RST);
    sockopt_close(&[fd]);
    Ok(())
}
fn smoke_abi_path_mtu_of_a_connection() -> TestResult {
    with_nic(|| {
        ip_pmtu::__forget_for_test(0, PEER);
        let result = connection_follows_the_way();
        ip_pmtu::__forget_for_test(0, PEER);
        result
    })
}
kernel_test_in!("syscall_abi/path-mtu", smoke_abi_path_mtu_of_a_connection);

/// The MTU that `IPV6_MTU` and `IPV6_PATHMTU` say, or their errno.
fn mtu6_of(fd: u64) -> Result<i64, &'static str> {
    let mut info = [0xffu8; 32];
    let (status, len) = sockopt_get(fd, so::IPPROTO_IPV6, IPV6_PATHMTU, &mut info)?;
    let mut mtu = [0u8; 4];
    let (other, _) = sockopt_get(fd, so::IPPROTO_IPV6, IPV6_MTU, &mut mtu)?;
    if status != other {
        return Err("IPV6_MTU and IPV6_PATHMTU do not agree");
    }
    if status != 0 {
        return Ok(status);
    }
    if len != 32 || info[..28] != [0; 28] || info[28..] != mtu {
        return Err("IPV6_PATHMTU is not an address of zeroes and the MTU");
    }
    Ok(i64::from(i32::from_ne_bytes(mtu)))
}

/// `IPV6_MTU` and `IPV6_PATHMTU`: the MTU of the route that a connected socket has, of
/// `lo` for an address of this host, of IPv4 for a v4-mapped peer. What a Packet Too Big
/// says counts for them, but from `IPV6_PMTUDISC_PROBE` on not for what is sent.
fn mtu_of_ipv6() -> Result<(), &'static str> {
    const PORT: u16 = 46_283;
    for (peer, mtu) in [
        (LOOP6, 65_536),
        (NIC6, 65_536),
        (mapped(LOOP4), 65_535),
        (mapped(NIC_ADDR), 65_535),
        (PEER6, 1500),
    ] {
        let fd = socket_for(At::Inet6(peer), SOCK_DGRAM)?;
        if mtu6_of(fd)? != ENOTCONN {
            return Err("a socket without a peer has an MTU");
        }
        if connect_at(fd, At::Inet6(peer), 53) != Some(0) || mtu6_of(fd)? != mtu {
            return Err("the MTU is not that of the route to the peer");
        }
        sockopt_close(&[fd]);
    }
    let fd = bound(At::Inet6(NIC6), SOCK_DGRAM, PORT)?;
    if connect_at(fd, At::Inet6(PEER6), 53) != Some(0) {
        return Err("connect failed");
    }
    let _ = left6();
    if send_to(fd, &[b'm'; 1400], &[], &[]) != Some(1400) {
        return Err("a datagram was refused");
    }
    let packet = one_left6()?;
    let mut error = Vec::from([2, 0, 0, 0]);
    error.extend_from_slice(&1300u32.to_be_bytes());
    error.extend_from_slice(&packet[..100]);
    let checksum = narf_net::ipv6_stack::icmp6_checksum(PEER6, NIC6, &error);
    error[2..4].copy_from_slice(&checksum.to_be_bytes());
    let mut arriving = Vec::from([0x60, 0, 0, 0, 0, error.len() as u8, 58, 64]);
    arriving.extend_from_slice(&PEER6);
    arriving.extend_from_slice(&NIC6);
    arriving.extend_from_slice(&error);
    let discover = |mode: i32| match sockopt_set_int(fd, so::IPPROTO_IPV6, IPV6_MTU_DISCOVER, mode)
    {
        Ok(0) => Ok(()),
        _ => Err("IPV6_MTU_DISCOVER was refused"),
    };
    discover(INTERFACE)?;
    narf_net::ipv6_stack::rx_frame(NIC, &arriving);
    if mtu6_of(fd)? != 1500 {
        return Err("IPV6_PMTUDISC_INTERFACE learned of the way");
    }
    discover(WANT)?;
    narf_net::ipv6_stack::rx_frame(NIC, &arriving);
    if mtu6_of(fd)? != 1300 {
        return Err("the MTU of the way does not count");
    }
    let _ = sockopt_get_int(fd, SOL_SOCKET, SO_ERROR)?;
    discover(PROBE)?;
    if send_to(fd, &[b'm'; 1400], &[], &[]) != Some(1400) || one_left6()?.len() != 1448 {
        return Err("IPV6_PMTUDISC_PROBE goes by the MTU of the way");
    }
    sockopt_close(&[fd]);
    Ok(())
}
fn smoke_abi_path_mtu_of_ipv6() -> TestResult {
    with_nic6(|| {
        narf_net::iface::add_addr(NIC, NIC_ADDR, 24);
        let result = mtu_of_ipv6();
        narf_net::ipv6_stack::__forget_path_mtu_for_test(0, PEER6);
        result
    })
}
kernel_test_in!("syscall_abi/path-mtu", smoke_abi_path_mtu_of_ipv6);
