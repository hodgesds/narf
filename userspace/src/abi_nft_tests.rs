// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Related Linux source: net/netfilter/nfnetlink.c (nfnetlink_rcv),
// net/netfilter/nf_tables_api.c (nf_tables_newtable).
// Linux kernel credits: see LICENSES.md.

//! Linux syscall ABI conformance — who may use an nfnetlink socket, who pays
//! for the rules, and what they do to the sockets of the host itself.

use alloc::vec::Vec;

use crate::abi_test_support::*;

const AF_NETLINK: u64 = 16;
const SOCK_RAW: u64 = 3;
const NETLINK_NETFILTER: u64 = 12;
const MSG_DONTWAIT: u64 = 0x40;
const CAP_NET_ADMIN: u64 = 1 << 12;

const NLM_F_REQUEST: u16 = 0x1;
const NLM_F_ACK: u16 = 0x4;
const NLM_F_DUMP: u16 = 0x300;
const NLM_F_CREATE: u16 = 0x400;
const NLMSG_ERROR: u16 = 2;
const NLMSG_DONE: u16 = 3;
const NFNL_MSG_BATCH_BEGIN: u16 = 0x10;
const NFNL_MSG_BATCH_END: u16 = 0x11;
/// `IPCTNL_MSG_CT_GET` of `NFNL_SUBSYS_CTNETLINK`.
const CT_GET: u16 = 0x0101;
/// `NFNL_SUBSYS_NFTABLES`, and its messages.
const NFTABLES: u16 = 10;
const NEWTABLE: u16 = NFTABLES << 8;
const GETTABLE: u16 = NEWTABLE | 1;
const DELTABLE: u16 = NEWTABLE | 2;
const NEWCHAIN: u16 = NEWTABLE | 3;
const NEWGEN: u16 = NEWTABLE | 15;
const GETGEN: u16 = NEWTABLE | 16;

fn open() -> Result<u64, &'static str> {
    let args = a2(AF_NETLINK, SOCK_RAW, NETLINK_NETFILTER);
    match call(Syscall::SocketOpen.raw(), args) {
        Some(fd) if fd >= 0 => Ok(fd as u64),
        _ => Err("an nfnetlink socket did not open"),
    }
}

fn close(fd: u64) {
    let _ = call(Syscall::Close.raw(), a0(fd));
}

/// Every capability but those in `without`.
fn drop_caps(without: u64) {
    crate::handlers::__test_set_caps(FAKE_TASK, u64::MAX & !without, u64::MAX & !without);
}

/// One message: `struct nlmsghdr`, `struct nfgenmsg` for NFPROTO_IPV4 and
/// what follows them.
fn message(kind: u16, flags: u16, res_id: u16, rest: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&(20 + rest.len() as u32).to_ne_bytes());
    out.extend_from_slice(&kind.to_ne_bytes());
    out.extend_from_slice(&(NLM_F_REQUEST | flags).to_ne_bytes());
    out.extend_from_slice(&7u32.to_ne_bytes());
    out.extend_from_slice(&0u32.to_ne_bytes());
    out.extend_from_slice(&[2, 0]);
    out.extend_from_slice(&res_id.to_be_bytes());
    out.extend_from_slice(rest);
    out
}

/// A batch with one message about table "abi", as `nft` sends it.
fn batch(kind: u16, flags: u16) -> Vec<u8> {
    // NFTA_TABLE_NAME.
    let name = [&8u16.to_ne_bytes()[..], &1u16.to_ne_bytes(), b"abi\0"].concat();
    [
        message(NFNL_MSG_BATCH_BEGIN, 0, NFTABLES, &[]),
        message(kind, NLM_F_ACK | flags, 0, &name),
        message(NFNL_MSG_BATCH_END, 0, NFTABLES, &[]),
    ]
    .concat()
}

fn add_table() -> Vec<u8> {
    batch(NEWTABLE, NLM_F_CREATE)
}

/// Send `request` and read all that comes back: the type of each message, and
/// the errno of an NLMSG_ERROR.
fn ask(fd: u64, request: &[u8]) -> Result<Vec<(u16, i64)>, &'static str> {
    let args = a3(fd, request.as_ptr() as u64, request.len() as u64, 0);
    if call(Syscall::SocketSend.raw(), args) != Some(request.len() as i64) {
        return Err("an nfnetlink request was not taken");
    }
    waiting(fd)
}

/// All that waits to be read, as [`ask`] gives it.
fn waiting(fd: u64) -> Result<Vec<(u16, i64)>, &'static str> {
    let mut replies = Vec::new();
    // More than the connections that earlier tests can have left.
    for _ in 0..5000 {
        let mut datagram = alloc::vec![0u8; 8192];
        let args = a3(fd, datagram.as_mut_ptr() as u64, 8192, MSG_DONTWAIT);
        let n = match call(Syscall::SocketRecv.raw(), args) {
            Some(n) if n >= 20 => n as usize,
            Some(EAGAIN) => return Ok(replies),
            _ => return Err("reading an nfnetlink answer failed"),
        };
        for reply in narf_net::netlink_dump::messages(&datagram[..n]) {
            let kind = u16::from_ne_bytes([reply[4], reply[5]]);
            let errno = [reply[16], reply[17], reply[18], reply[19]];
            let errno = i64::from(i32::from_ne_bytes(errno));
            replies.push((kind, if kind == NLMSG_ERROR { errno } else { 0 }));
        }
    }
    Err("an nfnetlink answer did not end")
}

/// One request of each kind: the generation, a listing of the tables, one of
/// the tracked connections, and a batch that adds and one that deletes the
/// table. With the last message of the answer to a caller that may.
fn requests() -> [(Vec<u8>, (u16, i64)); 5] {
    [
        (message(GETGEN, 0, 0, &[]), (NEWGEN, 0)),
        (message(GETTABLE, NLM_F_DUMP, 0, &[]), (NLMSG_DONE, 0)),
        (message(CT_GET, NLM_F_DUMP, 0, &[]), (NLMSG_DONE, 0)),
        (add_table(), (NLMSG_ERROR, 0)),
        (batch(DELTABLE, 0), (NLMSG_ERROR, 0)),
    ]
}

fn allowed(fd: u64) -> Result<(), &'static str> {
    for (request, last) in requests() {
        if ask(fd, &request)?.last() != Some(&last) {
            return Err("an nfnetlink request with CAP_NET_ADMIN was not answered");
        }
    }
    Ok(())
}

fn refused(fd: u64) -> Result<(), &'static str> {
    for (request, _) in requests() {
        if ask(fd, &request)? != [(NLMSG_ERROR, EPERM)] {
            return Err("an nfnetlink request without CAP_NET_ADMIN is not one EPERM");
        }
    }
    // The first message of a datagram is answered, the others are not.
    let two = message(GETGEN, 0, 0, &[]).repeat(2);
    if ask(fd, &two)? != [(NLMSG_ERROR, EPERM)] {
        return Err("a refused datagram got more than one answer");
    }
    Ok(())
}

/// `nfnetlink_rcv`: `netlink_net_capable(skb, CAP_NET_ADMIN)` comes before
/// anything else, listings included. Both the opener of the socket and the
/// sender have to hold it.
fn smoke_abi_nfnetlink_needs_cap_net_admin() -> TestResult {
    with_setup(|| {
        let by_admin = open()?;
        allowed(by_admin)?;
        drop_caps(CAP_NET_ADMIN);
        let by_other = open()?;
        refused(by_other)?;
        // The sender lacks it.
        refused(by_admin)?;
        // The opener lacked it.
        drop_caps(0);
        refused(by_other)?;
        allowed(by_admin)?;
        close(by_other);
        close(by_admin);
        Ok(())
    })
}
kernel_test_in!("syscall_abi/nft", smoke_abi_nfnetlink_needs_cap_net_admin);

/// `netlink_dump_start`: a socket reads one listing at a time. While it does,
/// another is `EBUSY`, and nothing of it is made.
fn smoke_abi_nfnetlink_one_dump_at_a_time() -> TestResult {
    const TABLES: usize = 200;
    with_setup(|| {
        let fd = open()?;
        let many = |kind: u16, flags: u16| {
            let mut datagram = message(NFNL_MSG_BATCH_BEGIN, 0, NFTABLES, &[]);
            for n in 0..TABLES {
                // NFTA_TABLE_NAME.
                let name = alloc::format!("d{n:06}\0");
                let name = [
                    &12u16.to_ne_bytes()[..],
                    &1u16.to_ne_bytes(),
                    name.as_bytes(),
                ]
                .concat();
                datagram.extend(message(kind, flags, 0, &name));
            }
            datagram.extend(message(NFNL_MSG_BATCH_END, 0, NFTABLES, &[]));
            datagram
        };
        if !ask(fd, &many(NEWTABLE, NLM_F_CREATE))?.is_empty() {
            return Err("adding tables failed");
        }
        let list = message(GETTABLE, NLM_F_DUMP, 0, &[]);
        let two = [&list[..], &list].concat();
        let replies = ask(fd, &two)?;
        let again = ask(fd, &list)?;
        let deleted = ask(fd, &many(DELTABLE, 0))?;
        close(fd);
        let count = |replies: &[(u16, i64)], of: (u16, i64)| {
            replies.iter().filter(|reply| **reply == of).count()
        };
        if count(&replies, (NLMSG_ERROR, -16)) != 1 || count(&replies, (NLMSG_DONE, 0)) != 1 {
            return Err("a second dump was not EBUSY");
        }
        if count(&replies, (NEWTABLE, 0)) != TABLES || count(&again, (NEWTABLE, 0)) != TABLES {
            return Err("a listing that is read in pieces is not whole");
        }
        if !deleted.is_empty() {
            return Err("deleting the tables failed");
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi/nft", smoke_abi_nfnetlink_one_dump_at_a_time);

/// `netlink_ack`: an error comes with the whole request, or with its header
/// where `NETLINK_CAP_ACK` is set.
fn smoke_abi_nfnetlink_errors_are_capped_on_request() -> TestResult {
    const SOL_NETLINK: u64 = 270;
    const NETLINK_CAP_ACK: u64 = 10;
    const ENOENT: i32 = 2;
    with_setup(|| {
        let fd = open()?;
        // NFTA_TABLE_NAME of a table that is not there.
        let name = [
            &9u16.to_ne_bytes()[..],
            &1u16.to_ne_bytes(),
            b"none\0\0\0\0",
        ]
        .concat();
        let request = message(GETTABLE, 0, 0, &name);
        let error = |len: usize, flags: u16| {
            let args = a3(fd, request.as_ptr() as u64, request.len() as u64, 0);
            if call(Syscall::SocketSend.raw(), args) != Some(request.len() as i64) {
                return Err("an nfnetlink request was not taken");
            }
            let mut reply = [0u8; 128];
            let args = a3(fd, reply.as_mut_ptr() as u64, 128, MSG_DONTWAIT);
            let got = call(Syscall::SocketRecv.raw(), args);
            let right = got == Some(len as i64)
                && reply[..4] == (len as u32).to_ne_bytes()
                && reply[4..6] == NLMSG_ERROR.to_ne_bytes()
                && reply[6..8] == flags.to_ne_bytes()
                && reply[16..20] == (-ENOENT).to_ne_bytes()
                && reply[20..len] == request[..len - 20];
            right
                .then_some(())
                .ok_or("an error does not quote what it should")
        };
        error(20 + request.len(), 0)?;
        let one = 1u32.to_ne_bytes();
        let args = a4(fd, SOL_NETLINK, NETLINK_CAP_ACK, one.as_ptr() as u64, 4);
        if call(Syscall::SocketSetSockOpt.raw(), args) != Some(0) {
            return Err("NETLINK_CAP_ACK failed");
        }
        // NLM_F_CAPPED.
        error(36, 0x100)?;
        close(fd);
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/nft",
    smoke_abi_nfnetlink_errors_are_capped_on_request
);

/// `nf_tables_table_notify`, `nf_tables_gen_notify`: a member of
/// NFNLGRP_NFTABLES hears of a change by another socket, and one that asks
/// with NLM_F_ECHO hears of its own before the acknowledgement.
fn smoke_abi_nft_tells_of_changes() -> TestResult {
    const SOL_NETLINK: u64 = 270;
    const NETLINK_ADD_MEMBERSHIP: u64 = 1;
    const NFNLGRP_NFTABLES: u32 = 7;
    const NLM_F_ECHO: u16 = 8;
    with_setup(|| {
        let monitor = open()?;
        let group = NFNLGRP_NFTABLES.to_ne_bytes();
        let args = a4(
            monitor,
            SOL_NETLINK,
            NETLINK_ADD_MEMBERSHIP,
            group.as_ptr() as u64,
            4,
        );
        if call(Syscall::SocketSetSockOpt.raw(), args) != Some(0) {
            return Err("joining NFNLGRP_NFTABLES failed");
        }
        let nft = open()?;
        let made = ask(nft, &batch(NEWTABLE, NLM_F_CREATE | NLM_F_ECHO))?;
        let heard = waiting(monitor)?;
        let deleted = ask(nft, &batch(DELTABLE, 0))?;
        let heard_of_end = waiting(monitor)?;
        close(nft);
        close(monitor);
        if made != [(NEWTABLE, 0), (NLMSG_ERROR, 0)] || deleted != [(NLMSG_ERROR, 0)] {
            return Err("the sender did not hear of its change once");
        }
        if heard != [(NEWTABLE, 0), (NEWGEN, 0)] || heard_of_end != [(DELTABLE, 0), (NEWGEN, 0)] {
            return Err("a member of the group did not hear of the changes");
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi/nft", smoke_abi_nft_tells_of_changes);

/// CAP_NET_ADMIN in a user namespace governs the network namespaces that it
/// owns, and not the initial one.
#[cfg(feature = "container")]
fn smoke_abi_nfnetlink_in_an_own_network_namespace() -> TestResult {
    const CLONE_NEWUSER: u64 = 0x1000_0000;
    const CLONE_NEWNET: u64 = 0x4000_0000;
    with_setup(|| {
        // The descriptor of a privileged opener does not lend its rights.
        let initial = open()?;
        drop_to_unprivileged_uid()?;
        refused(initial)?;
        if call(Syscall::Unshare.raw(), a0(CLONE_NEWUSER)) != Some(0) {
            return Err("unshare(CLONE_NEWUSER) failed");
        }
        let before = open()?;
        refused(before)?;
        refused(initial)?;
        if call(Syscall::Unshare.raw(), a0(CLONE_NEWNET)) != Some(0) {
            return Err("unshare(CLONE_NEWNET) failed");
        }
        let own = open()?;
        allowed(own)?;
        // The sockets stay in the network namespace they were opened in.
        refused(before)?;
        refused(initial)?;
        for fd in [own, before, initial] {
            close(fd);
        }
        Ok(())
    })
}
#[cfg(feature = "container")]
kernel_test_in!(
    "syscall_abi/nft",
    smoke_abi_nfnetlink_in_an_own_network_namespace
);

/// An attribute.
fn attr(kind: u16, value: &[u8]) -> Vec<u8> {
    let mut out = (4 + value.len() as u16).to_ne_bytes().to_vec();
    out.extend_from_slice(&kind.to_ne_bytes());
    out.extend_from_slice(value);
    out.resize(out.len().next_multiple_of(4), 0);
    out
}

/// `table inet abi { chain c { type filter hook <hook> priority 0; policy
/// drop; } }`.
fn drop_all(hook: u32) -> Vec<u8> {
    let place = [attr(1, &hook.to_be_bytes()), attr(2, &[0; 4])].concat();
    let chain = [
        attr(1, b"abi\0"),
        attr(3, b"c\0"),
        attr(4, &place),
        attr(5, &[0; 4]),
        attr(7, b"filter\0"),
    ]
    .concat();
    let mut table = message(NEWTABLE, NLM_F_CREATE, 0, &attr(1, b"abi\0"));
    let mut chain = message(NEWCHAIN, NLM_F_CREATE, 0, &chain);
    // NFPROTO_INET.
    (table[16], chain[16]) = (1, 1);
    [
        message(NFNL_MSG_BATCH_BEGIN, 0, NFTABLES, &[]),
        table,
        chain,
        message(NFNL_MSG_BATCH_END, 0, NFTABLES, &[]),
    ]
    .concat()
}

/// Delete what [`drop_all`] made.
fn accept_all() -> Vec<u8> {
    let mut request = batch(DELTABLE, 0);
    // The second message, behind the first of 20 bytes.
    request[20 + 16] = 1;
    request
}

/// [`with_setup`] with the hooks that a boot registers: the tests of the hooks
/// themselves leave others, or none.
fn with_hooks(body: impl FnOnce() -> Result<(), &'static str>) -> TestResult {
    narf_net::netfilter::__reset_all_for_test();
    narf_net::netfilter::filter::init_all_default_hooks();
    with_setup(body)
}

/// Run `check` while a chain at `hook` drops everything.
fn while_dropping(
    hook: u32,
    check: impl FnOnce() -> Result<(), &'static str>,
) -> Result<(), &'static str> {
    let nft = open()?;
    if !ask(nft, &drop_all(hook))?.is_empty() {
        return Err("a chain that drops everything was refused");
    }
    let outcome = check();
    let deleted = ask(nft, &accept_all())?;
    close(nft);
    outcome?;
    if deleted.last() != Some(&(NLMSG_ERROR, 0)) {
        return Err("the table was not deleted");
    }
    Ok(())
}

const LOCAL_IN: u32 = 1;
const LOCAL_OUT: u32 = 3;

/// 127.0.0.1 and ::1 with `port`, each with its address family.
fn loopback(port: u16) -> [(u64, Vec<u8>); 2] {
    let mut sin = alloc::vec![0u8; 16];
    sin[..2].copy_from_slice(&2u16.to_ne_bytes());
    sin[2..4].copy_from_slice(&port.to_be_bytes());
    sin[4..8].copy_from_slice(&[127, 0, 0, 1]);
    let mut sin6 = alloc::vec![0u8; 28];
    sin6[..2].copy_from_slice(&10u16.to_ne_bytes());
    sin6[2..4].copy_from_slice(&port.to_be_bytes());
    sin6[23] = 1;
    [(2, sin), (10, sin6)]
}

/// A socket of `kind` that does not block.
fn socket(family: u64, kind: u64, protocol: u64) -> Result<u64, &'static str> {
    const SOCK_NONBLOCK: u64 = 0x800;
    let args = a2(family, kind | SOCK_NONBLOCK, protocol);
    call(Syscall::SocketOpen.raw(), args)
        .and_then(|fd| u64::try_from(fd).ok())
        .ok_or("a socket did not open")
}

/// `tcp_v4_connect` and `tcp_v6_connect` to the host itself: the handshake
/// meets the hooks on `lo`. A SYN that is dropped is not answered, by a
/// listener or by a reset, so the connect goes on.
fn smoke_abi_nft_filters_connections_of_the_host_to_itself() -> TestResult {
    const SOCK_STREAM: u64 = 1;
    let on = |call_nr: Syscall, fd: u64, addr: &[u8]| {
        call(
            call_nr.raw(),
            a2(fd, addr.as_ptr() as u64, addr.len() as u64),
        )
    };
    let connects = |family: u64, addr: &[u8], expected: i64| {
        let fd = socket(family, SOCK_STREAM, 0)?;
        let result = on(Syscall::SocketConnect, fd, addr);
        close(fd);
        if result != Some(expected) {
            return Err("a connect to the host itself does not end as its rules say");
        }
        Ok(())
    };
    with_hooks(|| {
        for (family, addr) in loopback(47_123) {
            let listener = socket(family, SOCK_STREAM, 0)?;
            if on(Syscall::SocketBind, listener, &addr) != Some(0)
                || call(Syscall::SocketListen.raw(), a1(listener, 8)) != Some(0)
            {
                return Err("listening on the loopback address failed");
            }
            connects(family, &addr, 0)?;
            for hook in [LOCAL_IN, LOCAL_OUT] {
                while_dropping(hook, || connects(family, &addr, EINPROGRESS))?;
            }
            connects(family, &addr, 0)?;
            close(listener);
        }
        // Where nothing listens.
        for (family, addr) in loopback(47_124) {
            connects(family, &addr, ECONNREFUSED)?;
            while_dropping(LOCAL_IN, || connects(family, &addr, EINPROGRESS))?;
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/nft",
    smoke_abi_nft_filters_connections_of_the_host_to_itself
);

/// `ip_mc_output`: the copy of a broadcast that comes back to this host meets
/// the hooks too, and what LOCAL_OUT drops is `EPERM`, a multicast of which
/// nobody here is a member as well.
fn smoke_abi_nft_filters_broadcast_copies() -> TestResult {
    const SOCK_DGRAM: u64 = 2;
    const SOL_SOCKET: u64 = 1;
    const SO_BROADCAST: u64 = 6;
    const IPPROTO_IP: u64 = 0;
    const IP_MULTICAST_IF: u64 = 32;
    with_hooks(|| {
        let _devices = broadcast_devices()?;
        let [(family, mut addr), _] = loopback(47_125);
        let on = |call_nr: Syscall, fd: u64, addr: &[u8]| {
            let args = a2(fd, addr.as_ptr() as u64, addr.len() as u64);
            call(call_nr.raw(), args)
        };
        let listener = socket(family, SOCK_DGRAM, 0)?;
        addr[4..8].fill(0);
        if on(Syscall::SocketBind, listener, &addr) != Some(0) {
            return Err("bind to a wildcard address failed");
        }
        let sender = socket(family, SOCK_DGRAM, 0)?;
        let one = 1u32.to_ne_bytes();
        let args = a4(sender, SOL_SOCKET, SO_BROADCAST, one.as_ptr() as u64, 4);
        if call(Syscall::SocketSetSockOpt.raw(), args) != Some(0) {
            return Err("SO_BROADCAST failed");
        }
        addr[4..8].fill(255);
        if on(Syscall::SocketConnect, sender, &addr) != Some(0) {
            return Err("connect to the broadcast address failed");
        }
        let passes = |sent: i64, received: i64| {
            let args = a3(sender, b"all".as_ptr() as u64, 3, 0);
            let result = call(Syscall::SocketSend.raw(), args);
            let mut buf = [0u8; 4];
            let args = a3(listener, buf.as_mut_ptr() as u64, 4, MSG_DONTWAIT);
            if (result, call(Syscall::SocketRecv.raw(), args)) != (Some(sent), Some(received)) {
                return Err("a broadcast to this host does not go as its rules say");
            }
            Ok(())
        };
        passes(3, 3)?;
        while_dropping(LOCAL_IN, || passes(3, EAGAIN))?;
        while_dropping(LOCAL_OUT, || passes(EPERM, EAGAIN))?;
        passes(3, 3)?;

        addr[4..8].copy_from_slice(&[239, 255, 47, 125]);
        let multicast = || {
            let (data, to) = (b"all".as_ptr() as u64, addr.as_ptr() as u64);
            let args = a5(sender, data, 3, 0, to, addr.len() as u64);
            call(Syscall::SocketSend.raw(), args)
        };
        // Along the route, if there is one, and then out of `lo`.
        for through_lo in [false, true] {
            let lo = [127u8, 0, 0, 1];
            let args = a4(sender, IPPROTO_IP, IP_MULTICAST_IF, lo.as_ptr() as u64, 4);
            if through_lo && call(Syscall::SocketSetSockOpt.raw(), args) != Some(0) {
                return Err("IP_MULTICAST_IF(127.0.0.1) failed");
            }
            let usual = multicast();
            if through_lo && usual != Some(3) {
                return Err("a multicast through lo was not sent");
            }
            while_dropping(LOCAL_OUT, || {
                if usual == Some(3) && multicast() != Some(EPERM) {
                    return Err("a multicast that a rule drops is not EPERM");
                }
                Ok(())
            })?;
        }
        close(sender);
        close(listener);
        Ok(())
    })
}
kernel_test_in!("syscall_abi/nft", smoke_abi_nft_filters_broadcast_copies);

/// Who pays, which needs memory cgroups.
#[cfg(feature = "cgroup")]
mod memory {
    use super::*;

    const CONTROL: &[u8] = b"/sys/fs/cgroup/cgroup.subtree_control\0";
    const GROUP: &[u8] = b"/sys/fs/cgroup/t_nft\0";
    const CURRENT: &[u8] = b"/sys/fs/cgroup/t_nft/memory.current\0";
    const MAX: &[u8] = b"/sys/fs/cgroup/t_nft/memory.max\0";

    fn write_file(path: &[u8], text: &[u8]) -> Result<(), &'static str> {
        let fd = call_open(path.as_ptr() as u64, crate::fd::O_WRONLY as u64)
            .filter(|fd| *fd >= 0)
            .ok_or("opening a cgroup file for writing failed")? as u64;
        let args = a2(fd, text.as_ptr() as u64, text.len() as u64);
        let written = call(Syscall::Write.raw(), args);
        close(fd);
        if written != Some(text.len() as i64) {
            return Err("writing a cgroup file failed");
        }
        Ok(())
    }

    fn current() -> Result<u64, &'static str> {
        // The CPUs keep some for the next charge.
        narf_memory::kmem::__drain_for_test();
        let fd = call_open(CURRENT.as_ptr() as u64, crate::fd::O_RDONLY as u64)
            .filter(|fd| *fd >= 0)
            .ok_or("opening memory.current failed")? as u64;
        let mut text = [0u8; 32];
        let args = a2(fd, text.as_mut_ptr() as u64, text.len() as u64);
        let read = call(Syscall::Read.raw(), args);
        close(fd);
        let len = read.filter(|len| *len > 0).ok_or("reading failed")? as usize;
        core::str::from_utf8(&text[..len])
            .ok()
            .and_then(|text| text.trim().parse().ok())
            .ok_or("memory.current did not hold a number")
    }

    /// `nf_tables_newtable` allocates with GFP_KERNEL_ACCOUNT: the sender's memory
    /// cgroup pays, `memory.max` refuses with ENOMEM, and what was paid goes back
    /// when the table does, whoever deletes it.
    fn smoke_abi_nft_memory_is_charged_to_the_sender() -> TestResult {
        let mut built_in = true;
        let result = with_setup(|| {
            narf_filesystem::cgroupfs::task_exited(FAKE_TASK);
            narf_filesystem::cgroupfs::task_released(FAKE_TASK);
            let _ = call_rmdir(GROUP.as_ptr() as u64);
            if call_mkdir(GROUP.as_ptr() as u64, 0o755) != Some(0) {
                return Err("mkdir of the test cgroup failed");
            }
            if write_file(CONTROL, b"+memory").is_err() {
                built_in = false;
                let _ = call_rmdir(GROUP.as_ptr() as u64);
                return Ok(());
            }
            let outcome = (|| {
                narf_filesystem::cgroupfs::attach_by_path("/t_nft", FAKE_TASK)
                    .map_err(|_| "moving the test task into the cgroup failed")?;
                let fd = open()?;
                let add = || {
                    narf_memory::install_cgroup_pid_provider(|| Some(FAKE_TASK));
                    let replies = ask(fd, &add_table());
                    narf_memory::install_cgroup_pid_provider(|| None);
                    replies
                };
                let before = current()?;
                if add()?.last() != Some(&(NLMSG_ERROR, 0)) {
                    return Err("a table was refused below memory.max");
                }
                if current()? <= before {
                    return Err("a table was not charged to its maker's cgroup");
                }
                // No task of the cgroup deletes it.
                if ask(fd, &batch(DELTABLE, 0))?.last() != Some(&(NLMSG_ERROR, 0)) {
                    return Err("the table was not deleted");
                }
                if current()? != before {
                    return Err("a deleted table did not return its charge");
                }
                write_file(MAX, b"0")?;
                let replies = add();
                write_file(MAX, b"max")?;
                if replies?.last() != Some(&(NLMSG_ERROR, ENOMEM)) {
                    return Err("a table past memory.max was not ENOMEM");
                }
                if current()? != before {
                    return Err("a refused table left a charge behind");
                }
                close(fd);
                Ok(())
            })();
            narf_scheduler::install_memory_pid_provider();
            narf_filesystem::cgroupfs::task_exited(FAKE_TASK);
            narf_filesystem::cgroupfs::task_released(FAKE_TASK);
            let _ = write_file(CONTROL, b"-memory");
            let _ = call_rmdir(GROUP.as_ptr() as u64);
            outcome
        });
        if built_in {
            result
        } else {
            TestResult::Skip("the memory controller is not built in")
        }
    }
    kernel_test_in!(
        "syscall_abi/nft",
        smoke_abi_nft_memory_is_charged_to_the_sender
    );
}
