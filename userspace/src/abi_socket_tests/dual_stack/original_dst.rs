// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Related Linux source: net/netfilter/nf_conntrack_proto.c (getorigdst,
// ipv6_getorigdst), net/ipv6/ipv6_sockglue.c (ipv6_getsockopt).
// Linux kernel credits: see LICENSES.md.

//! `SO_ORIGINAL_DST` and `IP6T_SO_ORIGINAL_DST`.

use super::*;

const SO_ORIGINAL_DST: u64 = 80;
const IP: u64 = so::IPPROTO_IP;
const IPV6: u64 = so::IPPROTO_IPV6;

/// What the option says with room for `room` bytes, and the length after it.
fn ask(fd: u64, level: u64, room: usize) -> Result<(i64, Name, u32), &'static str> {
    let mut sockaddr = [0u8; 28];
    let (result, len) = sockopt_get(fd, level, SO_ORIGINAL_DST, &mut sockaddr[..room])?;
    Ok((result, name_of(&sockaddr), len))
}

fn errno(fd: u64, level: u64, room: usize) -> Result<i64, &'static str> {
    Ok(ask(fd, level, room)?.0)
}

/// Both ends of a connection to `at` within the host, where `listener` listens.
fn pair(listener: u64, at: At, port: u16) -> Result<(u64, u64), &'static str> {
    let client = socket_for(at, SOCK_STREAM)?;
    if connect_at(client, at, port) != Some(0) {
        return Err("connect within the host failed");
    }
    Ok((client, accept(listener)?.0))
}

/// `getorigdst`: the protocol, then the length, then whether the connection is tracked.
fn smoke_abi_original_dst_errnos() -> TestResult {
    const PORT: u16 = 46_320;
    with_setup(|| {
        for at in [At::Inet(LOOP4), At::Inet6(LOOP6)] {
            let datagrams = socket_for(at, SOCK_DGRAM)?;
            if errno(datagrams, IP, 28)? != ENOPROTOOPT || errno(datagrams, IP, 4)? != ENOPROTOOPT {
                return Err("a UDP socket is not ENOPROTOOPT");
            }
            let stream = socket_for(at, SOCK_STREAM)?;
            if errno(stream, IP, 15)? != EINVAL {
                return Err("a length that sockaddr_in does not fit is not EINVAL");
            }
            if errno(stream, IP, 16)? != ENOENT {
                return Err("a socket without a connection is not ENOENT");
            }
            let ipv6 = [errno(stream, IPV6, 27)?, errno(stream, IPV6, 28)?];
            let expected = match at {
                At::Inet(_) => [EOPNOTSUPP; 2],
                _ => [EINVAL, ENOENT],
            };
            if ipv6 != expected {
                return Err("IP6T_SO_ORIGINAL_DST has another errno");
            }
            sockopt_close(&[datagrams, stream]);
        }
        let listener = listening(At::Inet(LOOP4), PORT)?;
        let (client, conn) = pair(listener, At::Inet(LOOP4), PORT)?;
        if errno(client, IP, 16)? != ENOENT || errno(conn, IP, 16)? != ENOENT {
            return Err("a connection that nothing tracks is not ENOENT");
        }
        sockopt_close(&[client, conn, listener]);
        Ok(())
    })
}
kernel_test_in!("syscall_abi/original-dst", smoke_abi_original_dst_errnos);

/// An nfnetlink message to the `inet` family.
fn message(kind: u16, id: u16, rest: &[u8]) -> Vec<u8> {
    const NLM_F_REQUEST_CREATE: u16 = 0x401;
    let mut out = Vec::from((20 + rest.len() as u32).to_ne_bytes());
    out.extend_from_slice(&kind.to_ne_bytes());
    out.extend_from_slice(&NLM_F_REQUEST_CREATE.to_ne_bytes());
    out.extend_from_slice(&[0; 8]);
    // NFPROTO_INET.
    out.extend_from_slice(&[1, 0]);
    out.extend_from_slice(&id.to_be_bytes());
    out.extend_from_slice(rest);
    out
}

fn attr(kind: u16, value: &[u8]) -> Vec<u8> {
    let mut out = Vec::from((4 + value.len() as u16).to_ne_bytes());
    out.extend_from_slice(&kind.to_ne_bytes());
    out.extend_from_slice(value);
    out.resize(out.len().next_multiple_of(4), 0);
    out
}

/// `table inet t { chain c { type filter hook input priority 0; ct state } }`: a rule
/// that reads the state of connections, for which they are tracked.
fn track() -> Result<(), &'static str> {
    const NFTABLES: u16 = 10;
    const NEW: u16 = NFTABLES << 8;
    let (table, chain) = (attr(1, b"t\0"), attr(3, b"c\0"));
    let input = [attr(1, &1u32.to_be_bytes()), attr(2, &[0; 4])].concat();
    let chain = [&table[..], &chain, &attr(4, &input), &attr(7, b"filter\0")].concat();
    // NFTA_CT_DREG, and NFT_CT_STATE as NFTA_CT_KEY.
    let state = [attr(1, &1u32.to_be_bytes()), attr(2, &[0; 4])].concat();
    let expr = attr(1, &[attr(1, b"ct\0"), attr(2, &state)].concat());
    let rule = [&table[..], &attr(2, b"c\0"), &attr(4, &expr)].concat();
    let batch = [
        message(0x10, NFTABLES, &[]),
        message(NEW, 0, &table),
        message(NEW | 3, 0, &chain),
        message(NEW | 6, 0, &rule),
        message(0x11, NFTABLES, &[]),
    ]
    .concat();
    // AF_NETLINK, SOCK_RAW, NETLINK_NETFILTER.
    let nft = call(Syscall::SocketOpen.raw(), a2(16, 3, 12))
        .and_then(|fd| u64::try_from(fd).ok())
        .ok_or("an nfnetlink socket did not open")?;
    let sent = send_to(nft, &batch, &[], &[]);
    sockopt_close(&[nft]);
    match sent {
        Some(n) if n == batch.len() as i64 => Ok(()),
        _ => Err("the rule was not taken"),
    }
}

/// Run `body` while connections are tracked.
fn tracked(body: fn() -> Result<(), &'static str>) -> Result<(), &'static str> {
    use narf_net::netfilter;
    let as_at_boot = || {
        netfilter::__reset_all_for_test();
        netfilter::filter::init_all_default_hooks();
    };
    as_at_boot();
    let result = track().and_then(|()| body());
    as_at_boot();
    result
}

fn both_ends_learn_it() -> Result<(), &'static str> {
    const PORT: u16 = 46_321;
    let v4 = (AF_INET, mapped(LOOP4), PORT);
    // The listener's address, the client's, and what each level says.
    let cases = [
        (At::Inet(LOOP4), At::Inet(LOOP4), Some(v4), None),
        (At::Inet6(ANY6), At::Inet(LOOP4), Some(v4), None),
        (At::Inet6(ANY6), At::Inet6(mapped(LOOP4)), Some(v4), None),
        (
            At::Inet6(ANY6),
            At::Inet6(LOOP6),
            None,
            Some((AF_INET6, LOOP6, PORT)),
        ),
    ];
    for (own, to, ipv4, ipv6) in cases {
        let listener = listening(own, PORT)?;
        let (client, conn) = pair(listener, to, PORT)?;
        for (fd, family) in [(client, family(to)), (conn, family(own))] {
            for (level, expected) in [(IP, ipv4), (IPV6, ipv6)] {
                if level == IPV6 && family == AF_INET {
                    continue;
                }
                let (result, name, len) = ask(fd, level, 28)?;
                let right = match expected {
                    Some(expected) => (result, name) == (0, expected),
                    None => result == ENOENT,
                };
                if !right || len != 28 {
                    return Err("an end does not learn where the connection went");
                }
            }
        }
        let args = SyscallArgs {
            arg0: conn,
            arg1: if ipv4.is_some() { IP } else { IPV6 },
            arg2: SO_ORIGINAL_DST,
            arg3: BAD_USER_PTR,
            arg4: (&28u32 as *const u32) as u64,
            ..Default::default()
        };
        if call(Syscall::SocketGetSockOpt.raw(), args) != Some(EFAULT) {
            return Err("the address went to no memory without EFAULT");
        }
        sockopt_close(&[client, conn, listener]);
    }
    // A connection to another host has it from its first segment on.
    for to in [At::Inet(PEER), At::Inet6(mapped(PEER))] {
        let client = socket_for(to, SOCK_STREAM)?;
        if connect_at(client, to, 80) != Some(EINPROGRESS) {
            return Err("connect to another host failed");
        }
        if ask(client, IP, 16)? != (0, (AF_INET, mapped(PEER), 80), 16) {
            return Err("a connection to another host does not know where it goes");
        }
        sockopt_close(&[client]);
    }
    Ok(())
}
/// `getorigdst` and `ipv6_getorigdst`: both ends of a tracked connection learn where its
/// first segment went, by the level of the addresses that it has and in that family. The
/// length stays what it was.
fn smoke_abi_original_dst_of_tracked_connections() -> TestResult {
    with_nic(|| tracked(both_ends_learn_it))
}
kernel_test_in!(
    "syscall_abi/original-dst",
    smoke_abi_original_dst_of_tracked_connections
);
