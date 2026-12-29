// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Related Linux source: net/xdp/xsk.c (xsk_create, xsk_bind),
// net/netlink/af_netlink.c (netlink_allowed, netlink_bind,
// netlink_setsockopt, netlink_sendmsg, netlink_connect, netlink_lookup,
// do_one_broadcast), kernel/audit.c (audit_multicast_bind),
// net/ethtool/ioctl.c (dev_ethtool).
// Linux kernel credits: see LICENSES.md.

//! Linux syscall ABI conformance — the capabilities and the network namespace
//! that bypass sockets, netlink multicast groups and `SIOCETHTOOL` go by.

use crate::abi_test_support::*;

const AF_NETLINK: u64 = 16;
const AF_XDP: u64 = 44;
const AF_BYPASS: u64 = 45;
const SOCK_RAW: u64 = 3;
const NETLINK_ROUTE: u64 = 0;
const NETLINK_USERSOCK: u64 = 2;
const NETLINK_SOCK_DIAG: u64 = 4;
const NETLINK_XFRM: u64 = 6;
const NETLINK_AUDIT: u64 = 9;
const NETLINK_NETFILTER: u64 = 12;
const NETLINK_KOBJECT_UEVENT: u64 = 15;
const NETLINK_GENERIC: u64 = 16;
const SOL_NETLINK: u64 = 270;
const NETLINK_ADD_MEMBERSHIP: u64 = 1;
const NETLINK_DROP_MEMBERSHIP: u64 = 2;
const CAP_NET_ADMIN: u64 = 1 << 12;
const CAP_NET_RAW: u64 = 1 << 13;
const CAP_AUDIT_READ: u64 = 1 << 37;

fn sys(number: Syscall, args: SyscallArgs) -> i64 {
    call(number.raw(), args).unwrap_or(i64::MIN)
}

fn socket(domain: u64, kind: u64, protocol: u64) -> i64 {
    sys(Syscall::SocketOpen, a2(domain, kind, protocol))
}

fn open(domain: u64, protocol: u64) -> Result<u64, &'static str> {
    match socket(domain, SOCK_RAW, protocol) {
        fd if fd >= 0 => Ok(fd as u64),
        _ => Err("socket() failed"),
    }
}

fn close(fd: u64) {
    let _ = sys(Syscall::Close, a0(fd));
}

fn bind(fd: u64, addr: &[u8]) -> i64 {
    sys(
        Syscall::SocketBind,
        a2(fd, addr.as_ptr() as u64, addr.len() as u64),
    )
}

fn setsockopt(fd: u64, level: u64, name: u64, value: &[u8]) -> i64 {
    sys(
        Syscall::SocketSetSockOpt,
        a4(fd, level, name, value.as_ptr() as u64, value.len() as u64),
    )
}

/// Every capability but those in `without`.
fn drop_caps(without: u64) {
    crate::handlers::__test_set_caps(FAKE_TASK, u64::MAX & !without, u64::MAX & !without);
}

/// `xsk_create` asks for CAP_NET_RAW over the network namespace before it
/// looks at the type; the native bypass family is the same socket.
fn smoke_abi_bypass_sockets_need_cap_net_raw() -> TestResult {
    with_setup(|| {
        for family in [AF_XDP, AF_BYPASS] {
            close(open(family, 0)?);
        }
        drop_caps(CAP_NET_RAW);
        for family in [AF_XDP, AF_BYPASS] {
            for kind in [SOCK_RAW, 1] {
                if socket(family, kind, 0) != EPERM {
                    return Err("a bypass socket without CAP_NET_RAW is not EPERM");
                }
            }
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi", smoke_abi_bypass_sockets_need_cap_net_raw);

/// A 12-byte `struct sockaddr_nl` with port id 0.
fn sockaddr_nl(groups: u32) -> [u8; 12] {
    let mut addr = [0u8; 12];
    addr[0..2].copy_from_slice(&(AF_NETLINK as u16).to_ne_bytes());
    addr[8..12].copy_from_slice(&groups.to_ne_bytes());
    addr
}

/// What joining and leaving group 1 of `protocol` says: by `bind`, by
/// NETLINK_ADD_MEMBERSHIP and by NETLINK_DROP_MEMBERSHIP.
fn join_group(protocol: u64) -> Result<[i64; 3], &'static str> {
    let group = 1u32.to_ne_bytes();
    let fd = open(AF_NETLINK, protocol)?;
    let added = setsockopt(fd, SOL_NETLINK, NETLINK_ADD_MEMBERSHIP, &group);
    let dropped = setsockopt(fd, SOL_NETLINK, NETLINK_DROP_MEMBERSHIP, &group);
    close(fd);
    let fd = open(AF_NETLINK, protocol)?;
    let bound = bind(fd, &sockaddr_nl(1));
    close(fd);
    Ok([bound, added, dropped])
}

/// `netlink_allowed(sock, NL_CFG_F_NONROOT_RECV)`: the multicast groups of
/// XFRM and netfilter need CAP_NET_ADMIN over the network namespace, those of
/// route, sock_diag, uevent and generic netlink nothing, and audit's
/// CAP_AUDIT_READ. A bind without groups stays open to everyone.
fn smoke_abi_netlink_groups_need_the_family_capability() -> TestResult {
    const FREE: [u64; 4] = [
        NETLINK_ROUTE,
        NETLINK_SOCK_DIAG,
        NETLINK_KOBJECT_UEVENT,
        NETLINK_GENERIC,
    ];
    with_setup(|| {
        for protocol in [NETLINK_XFRM, NETLINK_NETFILTER, NETLINK_AUDIT] {
            if join_group(protocol)? != [0, 0, 0] {
                return Err("a privileged socket could not join a multicast group");
            }
        }
        drop_caps(CAP_NET_ADMIN | CAP_AUDIT_READ);
        for protocol in [NETLINK_XFRM, NETLINK_NETFILTER] {
            if join_group(protocol)? != [EPERM, EPERM, EPERM] {
                return Err("group membership without CAP_NET_ADMIN is not EPERM");
            }
            let fd = open(AF_NETLINK, protocol)?;
            let bound = bind(fd, &sockaddr_nl(0));
            close(fd);
            if bound != 0 {
                return Err("a bind that joins no group needs a capability");
            }
        }
        if join_group(NETLINK_AUDIT)? != [EPERM, EPERM, 0] {
            return Err("joining an audit group without CAP_AUDIT_READ is not EPERM");
        }
        for protocol in FREE {
            if join_group(protocol)? != [0, 0, 0] {
                return Err("an unprivileged socket could not join a public group");
            }
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi",
    smoke_abi_netlink_groups_need_the_family_capability
);

/// A 12-byte `struct sockaddr_nl` with a port id.
fn sockaddr_nl_to(portid: u32, groups: u32) -> [u8; 12] {
    let mut addr = sockaddr_nl(groups);
    addr[4..8].copy_from_slice(&portid.to_ne_bytes());
    addr
}

/// The port id of `fd`, 0 without one.
fn portid(fd: u64) -> i32 {
    let mut addr = [0u8; 12];
    let mut len = 12u32;
    let args = a2(fd, addr.as_mut_ptr() as u64, &raw mut len as u64);
    if sys(Syscall::SocketGetSockName, args) != 0 {
        return 0;
    }
    i32::from_ne_bytes([addr[4], addr[5], addr[6], addr[7]])
}

fn connect(fd: u64, addr: &[u8]) -> i64 {
    sys(
        Syscall::SocketConnect,
        a2(fd, addr.as_ptr() as u64, addr.len() as u64),
    )
}

/// `sendto`, or `send` with an empty address.
fn send_to(fd: u64, buf: &[u8], addr: &[u8]) -> i64 {
    let to = if addr.is_empty() {
        0
    } else {
        addr.as_ptr() as u64
    };
    sys(
        Syscall::SocketSend,
        a5(
            fd,
            buf.as_ptr() as u64,
            buf.len() as u64,
            0,
            to,
            addr.len() as u64,
        ),
    )
}

fn recv(fd: u64, buf: &mut [u8]) -> i64 {
    const MSG_DONTWAIT: u64 = 0x40;
    sys(
        Syscall::SocketRecv,
        a3(fd, buf.as_mut_ptr() as u64, buf.len() as u64, MSG_DONTWAIT),
    )
}

/// `netlink_allowed(sock, NL_CFG_F_NONROOT_SEND)`: naming another socket or a
/// group as the destination needs CAP_NET_ADMIN over the network namespace,
/// when it is sent to and when it is connected to. NETLINK_USERSOCK needs
/// nothing, and neither does a request to the kernel.
fn smoke_abi_netlink_sends_to_others_need_cap_net_admin() -> TestResult {
    const PORT: u32 = 71_101;
    const GROUP: u32 = 1 << 21;
    with_setup(|| {
        let mut buf = [0u8; 16];
        let receiver = open(AF_NETLINK, NETLINK_KOBJECT_UEVENT)?;
        let usersock = open(AF_NETLINK, NETLINK_USERSOCK)?;
        if bind(receiver, &sockaddr_nl_to(PORT, GROUP)) != 0
            || bind(usersock, &sockaddr_nl_to(PORT, 0)) != 0
        {
            return Err("netlink bind failed");
        }
        let sender = open(AF_NETLINK, NETLINK_KOBJECT_UEVENT)?;
        let connected = open(AF_NETLINK, NETLINK_KOBJECT_UEVENT)?;
        if connect(connected, &sockaddr_nl_to(PORT, 0)) != 0 {
            return Err("a privileged connect to a port id failed");
        }
        for to in [sockaddr_nl_to(PORT, 0), sockaddr_nl_to(0, GROUP)] {
            if send_to(sender, b"one", &to) != 3 || recv(receiver, &mut buf) != 3 {
                return Err("a privileged send to a port id or a group did not arrive");
            }
        }

        drop_caps(CAP_NET_ADMIN);
        for to in [sockaddr_nl_to(PORT, 0), sockaddr_nl_to(0, GROUP)] {
            if send_to(sender, b"two", &to) != EPERM || connect(sender, &to) != EPERM {
                return Err("a port id or a group without CAP_NET_ADMIN is not EPERM");
            }
        }
        if recv(receiver, &mut buf) != EAGAIN {
            return Err("a refused send was delivered");
        }
        if connect(sender, &sockaddr_nl_to(0, 0)) != 0 {
            return Err("connecting to the kernel needs a capability");
        }
        if send_to(connected, b"three", &[]) != 5 || recv(receiver, &mut buf) != 5 {
            return Err("a socket that is connected already could not send");
        }
        let other = open(AF_NETLINK, NETLINK_USERSOCK)?;
        if send_to(other, b"four", &sockaddr_nl_to(PORT, 0)) != 4 || recv(usersock, &mut buf) != 4 {
            return Err("NETLINK_USERSOCK needs a capability to send");
        }
        for fd in [receiver, usersock, sender, connected, other] {
            close(fd);
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi",
    smoke_abi_netlink_sends_to_others_need_cap_net_admin
);

/// `netlink_sendmsg` with a group and a port id: the group gets the message,
/// then the port id does, and that is the answer. `netlink_getsockbyportid`: a
/// connected socket takes messages from its peer only.
fn smoke_abi_netlink_group_and_port_id_and_connected_peer() -> TestResult {
    const PORT: u32 = 71_103;
    const NO_PORT: u32 = 71_104;
    const GROUP: u32 = 1 << 23;
    with_setup(|| {
        let mut buf = [0u8; 16];
        let sender = open(AF_NETLINK, NETLINK_USERSOCK)?;
        let member = open(AF_NETLINK, NETLINK_USERSOCK)?;
        let both = open(AF_NETLINK, NETLINK_USERSOCK)?;
        if bind(member, &sockaddr_nl(GROUP)) != 0 || bind(both, &sockaddr_nl_to(PORT, GROUP)) != 0 {
            return Err("netlink bind failed");
        }
        if send_to(sender, b"one", &sockaddr_nl_to(PORT, GROUP)) != 3
            || recv(member, &mut buf) != 3
            || recv(both, &mut buf) != 3
        {
            return Err("a send to a group and a port id did not reach both");
        }
        if recv(both, &mut buf) != EAGAIN {
            return Err("the port id got the message a second time through the group");
        }
        // Nobody has the port id; NETLINK_USERSOCK has no kernel socket.
        for port in [NO_PORT, 0] {
            if send_to(sender, b"four", &sockaddr_nl_to(port, GROUP)) != ECONNREFUSED
                || recv(member, &mut buf) != 4
                || recv(both, &mut buf) != 4
            {
                return Err("a send to a group and no port id");
            }
        }

        if connect(member, &sockaddr_nl_to(PORT, 0)) != 0 {
            return Err("netlink connect failed");
        }
        let to_member = sockaddr_nl_to(portid(member) as u32, 0);
        if send_to(sender, b"one", &to_member) != ECONNREFUSED {
            return Err("a connected socket took a message from another");
        }
        if send_to(both, b"one", &to_member) != 3 || recv(member, &mut buf) != 3 {
            return Err("a connected socket did not get the message of its peer");
        }
        // AF_UNSPEC ends the connection.
        if connect(member, &[0u8; 12]) != 0
            || send_to(sender, b"one", &to_member) != 3
            || recv(member, &mut buf) != 3
        {
            return Err("a socket that is not connected any more refused a message");
        }
        for fd in [sender, member, both] {
            close(fd);
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi",
    smoke_abi_netlink_group_and_port_id_and_connected_peer
);

/// Netlink port ids and groups are those of the socket's network namespace:
/// what a socket sends, and what the kernel says about a change that a request
/// made, stays in it (`netlink_lookup`, `do_one_broadcast`).
#[cfg(feature = "container")]
fn smoke_abi_netlink_messages_stay_in_the_namespace() -> TestResult {
    use narf_net::netlink_route::link_ops::rtnl_link_ops_get;

    const CLONE_NEWNET: u64 = 0x4000_0000;
    const PORT: u32 = 71_102;
    const GROUP: u32 = 1 << 22;
    const RTMGRP_LINK: u32 = 1;
    const RTM_NEWLINK: u16 = 16;
    const NLMSG_ERROR: u16 = 2;
    const DEV: &str = "nlscope0";

    struct Dummy;
    impl Drop for Dummy {
        fn drop(&mut self) {
            if let Some(dellink) = rtnl_link_ops_get("dummy").and_then(|ops| ops.dellink) {
                let _ = dellink(DEV);
            }
        }
    }
    /// `ip link add nlscope0 type dummy`, to be acknowledged.
    fn new_dummy() -> [u8; 64] {
        let mut msg = [0u8; 64];
        msg[0..4].copy_from_slice(&64u32.to_ne_bytes());
        msg[4..6].copy_from_slice(&RTM_NEWLINK.to_ne_bytes());
        // NLM_F_REQUEST | NLM_F_ACK | NLM_F_EXCL | NLM_F_CREATE.
        msg[6..8].copy_from_slice(&0x605u16.to_ne_bytes());
        // The ifinfomsg (16..32) is all zero. IFLA_IFNAME:
        msg[32..34].copy_from_slice(&13u16.to_ne_bytes());
        msg[34..36].copy_from_slice(&3u16.to_ne_bytes());
        msg[36..44].copy_from_slice(DEV.as_bytes());
        // IFLA_LINKINFO { IFLA_INFO_KIND }:
        msg[48..50].copy_from_slice(&16u16.to_ne_bytes());
        msg[50..52].copy_from_slice(&18u16.to_ne_bytes());
        msg[52..54].copy_from_slice(&10u16.to_ne_bytes());
        msg[54..56].copy_from_slice(&1u16.to_ne_bytes());
        msg[56..61].copy_from_slice(b"dummy");
        msg
    }

    with_setup(|| {
        let mut buf = [0u8; 2048];
        let outer = open(AF_NETLINK, NETLINK_KOBJECT_UEVENT)?;
        let outer_route = open(AF_NETLINK, NETLINK_ROUTE)?;
        if bind(outer, &sockaddr_nl_to(PORT, GROUP)) != 0
            || bind(outer_route, &sockaddr_nl(RTMGRP_LINK)) != 0
        {
            return Err("netlink bind failed");
        }
        if sys(Syscall::Unshare, a0(CLONE_NEWNET)) != 0 {
            return Err("unshare(CLONE_NEWNET)");
        }
        let inner = open(AF_NETLINK, NETLINK_KOBJECT_UEVENT)?;
        let inner_route = open(AF_NETLINK, NETLINK_ROUTE)?;
        let sender = open(AF_NETLINK, NETLINK_KOBJECT_UEVENT)?;
        if send_to(sender, b"one", &sockaddr_nl_to(PORT, 0)) != ECONNREFUSED {
            return Err("a port id of another network namespace was found");
        }
        if bind(inner, &sockaddr_nl_to(PORT, GROUP)) != 0
            || bind(inner_route, &sockaddr_nl(RTMGRP_LINK)) != 0
        {
            return Err("a port id is taken by a socket of another network namespace");
        }
        for to in [sockaddr_nl_to(PORT, 0), sockaddr_nl_to(0, GROUP)] {
            if send_to(sender, b"one", &to) != 3 || recv(inner, &mut buf) != 3 {
                return Err("a message did not arrive in its own network namespace");
            }
            if recv(outer, &mut buf) != EAGAIN {
                return Err("a message arrived in another network namespace");
            }
        }

        let changer = open(AF_NETLINK, NETLINK_ROUTE)?;
        let _dummy = Dummy;
        if send_to(changer, &new_dummy(), &[]) != 64
            || recv(changer, &mut buf) < 20
            || buf[4..6] != NLMSG_ERROR.to_ne_bytes()
            || buf[16..20] != [0; 4]
        {
            return Err("creating a device in the network namespace failed");
        }
        if recv(inner_route, &mut buf) < 16 || buf[4..6] != RTM_NEWLINK.to_ne_bytes() {
            return Err("the namespace was not told about its new device");
        }
        if recv(outer_route, &mut buf) != EAGAIN {
            return Err("another namespace was told about the new device");
        }
        for fd in [outer, outer_route, inner, inner_route, sender, changer] {
            close(fd);
        }
        Ok(())
    })
}
#[cfg(feature = "container")]
kernel_test_in!(
    "syscall_abi",
    smoke_abi_netlink_messages_stay_in_the_namespace
);

/// `uevent_net_rcv`: root of a user namespace sends the listeners of its network
/// namespace a uevent, which comes from the kernel's port id and group 1 with the
/// sender's ids and a number after it. The kernel's own about the devices of the
/// namespace are from its root (`uevent_net_broadcast_tagged`).
#[cfg(feature = "container")]
fn smoke_abi_uevents_from_the_namespaces_root() -> TestResult {
    use crate::socket::{SocketFile, Ucred};
    use alloc::vec::Vec;
    use narf_filesystem::uevent::{emit, UeventAction, UeventReader};
    const SOL_SOCKET: u64 = 1;
    const SO_PASSCRED: u64 = 16;
    const EVENT: &[u8] = b"add@/devices/x\0ACTION=add\0";
    const DEVICE: &str = "/devices/virtual/ns-root";

    /// A message of type NLMSG_MIN_TYPE with NLM_F_REQUEST and NLM_F_ACK.
    fn message(event: &[u8]) -> Vec<u8> {
        let mut message = Vec::new();
        message.extend_from_slice(&(16 + event.len() as u32).to_ne_bytes());
        message.extend_from_slice(&16u16.to_ne_bytes());
        message.extend_from_slice(&5u16.to_ne_bytes());
        message.extend_from_slice(&[0; 8]);
        message.extend_from_slice(event);
        message
    }

    crate::abi_net_owner_tests::as_root_of_a_namespace(|net| {
        let monitor = open(AF_NETLINK, NETLINK_KOBJECT_UEVENT)?;
        let sender = open(AF_NETLINK, NETLINK_KOBJECT_UEVENT)?;
        if bind(monitor, &sockaddr_nl(1)) != 0
            || setsockopt(monitor, SOL_SOCKET, SO_PASSCRED, &1u32.to_ne_bytes()) != 0
        {
            return Err("no monitor");
        }
        // What the kernel says to `event`.
        let answer = |event: &[u8]| {
            let mut buf = [0u8; 64];
            let sent = message(event);
            let whole = send_to(sender, &sent, &sockaddr_nl(0)) == sent.len() as i64;
            let answered = recv(sender, &mut buf) >= 20 && buf[4..6] == 2u16.to_ne_bytes();
            (whole && answered).then(|| i32::from_ne_bytes([buf[16], buf[17], buf[18], buf[19]]))
        };
        if answer(EVENT) != Some(0) {
            return Err("the namespace's root cannot send a uevent");
        }

        let (mut name, mut control, mut buf) = ([0u8; 12], [0u8; 64], [0u8; 128]);
        let mut iov = [0u8; 16];
        iov[..8].copy_from_slice(&(buf.as_mut_ptr() as u64).to_ne_bytes());
        iov[8..].copy_from_slice(&(buf.len() as u64).to_ne_bytes());
        let mut msg = [0u8; 56];
        msg[..8].copy_from_slice(&(name.as_mut_ptr() as u64).to_ne_bytes());
        msg[8..12].copy_from_slice(&(name.len() as u32).to_ne_bytes());
        msg[16..24].copy_from_slice(&(iov.as_ptr() as u64).to_ne_bytes());
        msg[24..32].copy_from_slice(&1u64.to_ne_bytes());
        msg[32..40].copy_from_slice(&(control.as_mut_ptr() as u64).to_ne_bytes());
        msg[40..48].copy_from_slice(&(control.len() as u64).to_ne_bytes());
        let got = sys(
            Syscall::SocketRecvMsg,
            a2(monitor, msg.as_mut_ptr() as u64, 0),
        );
        let got = &buf[..usize::try_from(got).map_err(|_| "the monitor got no uevent")?];
        let number = got.strip_prefix(EVENT).ok_or("not the uevent sent")?;
        if !number.starts_with(b"SEQNUM=") || !number.ends_with(b"\0") {
            return Err("a uevent of a program has no number");
        }
        if name[4..] != [0, 0, 0, 0, 1, 0, 0, 0] {
            return Err("a uevent of a program is not from the kernel's address");
        }
        // SOL_SOCKET, SCM_CREDENTIALS; then pid, uid and gid.
        if control[8..16] != [1, 0, 0, 0, 2, 0, 0, 0] || control[20..28] != [0; 8] {
            return Err("a uevent of a program has not its sender's ids");
        }

        if answer(&[b'x'; 2048]) != Some(-22) {
            return Err("a uevent that is too long is not EINVAL");
        }
        crate::handlers::__test_set_caps(FAKE_TASK, 0, 0);
        if answer(EVENT) != Some(-1) {
            return Err("sending a uevent without CAP_SYS_ADMIN is not EPERM");
        }
        if recv(monitor, &mut [0u8; 16]) != EAGAIN {
            return Err("a uevent that was refused went out");
        }

        let mut reader = UeventReader::new();
        emit(UeventAction::Change, DEVICE.into(), "net".into());
        let mut events = reader.drain(16).into_iter();
        let mut event = events
            .find(|event| event.devpath.as_str() == DEVICE)
            .ok_or("no uevent of the kernel")?;
        let socket = SocketFile::with_protocol(
            AF_NETLINK as u16,
            SOCK_RAW as u32,
            NETLINK_KOBJECT_UEVENT as u32,
        );
        for (net_ns, id) in [(0, 0), (net.id(), 1000)] {
            event.net_ns = Some(net_ns);
            socket.record_uevent_sender(&event);
            let root = Ucred {
                pid: 0,
                uid: id,
                gid: id,
            };
            if socket.take_netlink_user_recv_cred() != Some(root) {
                return Err("a uevent of the kernel is not from the namespace's root");
            }
        }
        close(monitor);
        close(sender);
        Ok(())
    })
}
#[cfg(feature = "container")]
kernel_test_in!("syscall_abi", smoke_abi_uevents_from_the_namespaces_root);

/// `kobject_uevent_net_broadcast`: a monitor in another network namespace hears of
/// no network device of the initial one, however it joined the group; a device
/// that is no network device is everybody's.
#[cfg(feature = "container")]
fn smoke_abi_uevents_of_network_devices_stay_in_the_namespace() -> TestResult {
    use narf_filesystem::uevent::{emit, UeventAction};
    const CLONE_NEWNET: u64 = 0x4000_0000;
    let event = |subsystem: &str| {
        emit(
            UeventAction::Change,
            "/devices/virtual/ns-smoke".into(),
            subsystem.into(),
        )
    };
    with_setup(|| {
        let mut buf = [0u8; 512];
        let outer = open(AF_NETLINK, NETLINK_KOBJECT_UEVENT)?;
        if setsockopt(
            outer,
            SOL_NETLINK,
            NETLINK_ADD_MEMBERSHIP,
            &1u32.to_ne_bytes(),
        ) != 0
        {
            return Err("NETLINK_ADD_MEMBERSHIP");
        }
        if sys(Syscall::Unshare, a0(CLONE_NEWNET)) != 0 {
            return Err("unshare(CLONE_NEWNET)");
        }
        let inner = open(AF_NETLINK, NETLINK_KOBJECT_UEVENT)?;
        if bind(inner, &sockaddr_nl(1)) != 0 {
            return Err("netlink bind failed");
        }
        event("net");
        if recv(outer, &mut buf) <= 0 {
            return Err("the initial namespace did not hear of its own device");
        }
        if recv(inner, &mut buf) != EAGAIN {
            return Err("a namespace heard of a network device of another one");
        }
        event("ns-smoke");
        for fd in [outer, inner] {
            if recv(fd, &mut buf) <= 0 {
                return Err("a device of no namespace was not told to everybody");
            }
        }
        if setsockopt(
            outer,
            SOL_NETLINK,
            NETLINK_DROP_MEMBERSHIP,
            &1u32.to_ne_bytes(),
        ) != 0
        {
            return Err("NETLINK_DROP_MEMBERSHIP");
        }
        event("ns-smoke");
        if recv(outer, &mut buf) != EAGAIN {
            return Err("a socket that left the group got an event");
        }
        close(outer);
        close(inner);
        Ok(())
    })
}
#[cfg(feature = "container")]
kernel_test_in!(
    "syscall_abi",
    smoke_abi_uevents_of_network_devices_stay_in_the_namespace
);

/// What `/proc/sys/net` sets for the machine is changed from the initial network
/// namespace only, what it sets for a device from the one of the device, what each
/// namespace has for itself from there, and
/// `conf` has a directory for the devices of the reader's namespace only.
#[cfg(feature = "container")]
fn smoke_abi_net_sysctls_belong_to_a_namespace() -> TestResult {
    const CLONE_NEWNET: u64 = 0x4000_0000;
    const DEVS: [&str; 2] = ["sysctlns0", "sysctlns1"];
    struct Devs;
    impl Drop for Devs {
        fn drop(&mut self) {
            for dev in DEVS {
                narf_net::iface::unregister(dev);
            }
        }
    }
    /// Write what the file at `path` holds back into it; the errno of `open` or
    /// `write`.
    fn rewrite(path: &str) -> Result<i64, &'static str> {
        let mut name = [0u8; 80];
        name[..path.len()].copy_from_slice(path.as_bytes());
        let fd = call_open(name.as_ptr() as u64, 2).ok_or("open")?;
        if fd < 0 {
            return Ok(fd);
        }
        let mut value = [0u8; 32];
        let len = sys(
            Syscall::Read,
            a2(fd as u64, value.as_mut_ptr() as u64, value.len() as u64),
        );
        if len <= 0 {
            return Err("cannot read the setting");
        }
        let wrote = sys(
            Syscall::Write,
            a2(fd as u64, value.as_ptr() as u64, len as u64),
        );
        close(fd as u64);
        Ok(if wrote == len { 0 } else { wrote })
    }
    fn listed(dev: &str) -> bool {
        use narf_filesystem::{procfs::ProcDynamicDir, DirOps};
        let path = ["sys", "net", "ipv4", "conf"].map(alloc::string::String::from);
        let conf = ProcDynamicDir {
            path_components: path.into(),
        };
        let mut entries = conf.iter();
        entries.any(|entry| entry.name == dev)
    }
    const SHARED: &str = "/proc/sys/net/ipv4/udp_rmem_min";
    const OWN: [&str; 2] = [
        "/proc/sys/net/ipv4/ip_forward",
        "/proc/sys/net/ipv4/conf/all/rp_filter",
    ];
    const HOSTS: &str = "/proc/sys/net/ipv4/conf/sysctlns0/forwarding";
    with_setup(|| {
        fn send(_: u64, _: &[u8], _: narf_net::TxMeta) -> Result<(), ()> {
            Ok(())
        }
        let new = |ns, dev, n| {
            narf_net::iface::try_register_with_context(ns, dev, [2, 0, 0, 0, 0x5c, n], 0, send, 0)
        };
        let _devs = Devs;
        new(0, DEVS[0], 1).map_err(|_| "a device of the initial namespace")?;
        for path in OWN.into_iter().chain([SHARED, HOSTS]) {
            if rewrite(path)? != 0 {
                return Err("the initial namespace cannot change a setting");
            }
        }
        if sys(Syscall::Unshare, a0(CLONE_NEWNET)) != 0 {
            return Err("unshare(CLONE_NEWNET)");
        }
        let ns = crate::namespaces::current_net_ns(FAKE_TASK)
            .ok_or("no private network namespace")?
            .id();
        new(ns, DEVS[1], 2).map_err(|_| "a device of the namespace")?;
        if rewrite(HOSTS)? != ENOENT || listed(DEVS[0]) || !listed(DEVS[1]) || !listed("all") {
            return Err("conf has not the devices of the reader's namespace");
        }
        if rewrite(SHARED)? != EPERM {
            return Err("another namespace changed a setting that is not its own");
        }
        for path in OWN.into_iter().chain([
            "/proc/sys/net/ipv4/conf/sysctlns1/forwarding",
            "/proc/sys/net/ipv6/conf/sysctlns1/accept_ra",
        ]) {
            if rewrite(path)? != 0 {
                return Err("a namespace cannot change its settings, or those of its device");
            }
        }
        Ok(())
    })
}
#[cfg(feature = "container")]
kernel_test_in!("syscall_abi", smoke_abi_net_sysctls_belong_to_a_namespace);

/// `netlink_autobind`: the first socket of a protocol that does not ask for a
/// port id gets the process id, the next ones ids that no process has.
#[cfg(feature = "container")]
fn smoke_abi_netlink_autobind_starts_at_the_process_id() -> TestResult {
    const CLONE_NEWNET: u64 = 0x4000_0000;
    with_setup(|| {
        // In a namespace where no socket has a port id yet.
        if sys(Syscall::Unshare, a0(CLONE_NEWNET)) != 0 {
            return Err("unshare(CLONE_NEWNET)");
        }
        let pid = sys(Syscall::GetPid, a0(0));
        let any = sockaddr_nl_to(0, 0);
        let first = open(AF_NETLINK, NETLINK_ROUTE)?;
        let second = open(AF_NETLINK, NETLINK_ROUTE)?;
        let third = open(AF_NETLINK, NETLINK_ROUTE)?;
        let other = open(AF_NETLINK, NETLINK_USERSOCK)?;
        for fd in [first, second, third, other] {
            if bind(fd, &any) != 0 {
                return Err("bind without a port id failed");
            }
        }
        if i64::from(portid(first)) != pid || i64::from(portid(other)) != pid {
            return Err("the first socket of a protocol did not get the process id");
        }
        if portid(second) >= -4096 || portid(third) >= -4096 || portid(second) == portid(third) {
            return Err("a later socket did not get an id of its own below the process ids");
        }
        // Again to its own id, but not to another.
        if bind(second, &sockaddr_nl_to(portid(second) as u32, 0)) != 0
            || bind(second, &sockaddr_nl_to(portid(third) as u32, 0)) != EINVAL
        {
            return Err("binding again to the port id");
        }
        for fd in [first, second, third, other] {
            close(fd);
        }
        Ok(())
    })
}
#[cfg(feature = "container")]
kernel_test_in!(
    "syscall_abi",
    smoke_abi_netlink_autobind_starts_at_the_process_id
);

/// `dev_ethtool` runs the command word it read and checked, whatever the
/// request holds there when the rest of it is copied in.
fn smoke_ethtool_request_keeps_the_checked_command() -> TestResult {
    const ETHTOOL_GRINGPARAM: u32 = 0x10;
    const ETHTOOL_SRINGPARAM: u32 = 0x11;
    const ETHTOOL_GSTRINGS: u32 = 0x1b;
    // An unchanged request with a length of its own: two 32-byte strings.
    let whole = crate::socket::copy_ethtool_request(ETHTOOL_GSTRINGS.to_ne_bytes(), |buf| {
        buf.fill(0);
        buf[..4].copy_from_slice(&ETHTOOL_GSTRINGS.to_ne_bytes());
        buf[8..12].copy_from_slice(&2u32.to_ne_bytes());
        Ok(())
    });
    if !matches!(&whole, Ok(b) if b.len() == 12 + 64 && b[..4] == ETHTOOL_GSTRINGS.to_ne_bytes() && b[8] == 2)
    {
        return TestResult::Fail("a variable-length request was not copied whole");
    }
    let mut copies = 0;
    let changed = crate::socket::copy_ethtool_request(ETHTOOL_GRINGPARAM.to_ne_bytes(), |buf| {
        copies += 1;
        buf.fill(7);
        buf[..4].copy_from_slice(&ETHTOOL_SRINGPARAM.to_ne_bytes());
        Ok(())
    });
    match changed {
        Ok(b) if copies == 2 && b.len() == 36 && b[4..] == [7u8; 32] => {
            if b[..4] == ETHTOOL_GRINGPARAM.to_ne_bytes() {
                TestResult::Pass
            } else {
                TestResult::Fail("the request carries another command than the checked one")
            }
        }
        _ => TestResult::Fail("a fixed-length request was not copied whole"),
    }
}
kernel_test_in!(
    "syscall_abi/ethtool",
    smoke_ethtool_request_keeps_the_checked_command
);

/// `xsk_bind` finds the device in the socket's own network namespace
/// (`dev_get_by_index(sock_net(sk), ...)`): one of another namespace is
/// ENODEV by index and by name, `lo` is the namespace's own, and the
/// namespace is the socket's, not that of the task that binds it.
#[cfg(feature = "container")]
fn smoke_abi_xdp_bind_uses_the_sockets_net_namespace() -> TestResult {
    use narf_net::bypass::{classifier::classify_after_xdp_on, Verdict};

    const CLONE_NEWNET: u64 = 0x4000_0000;
    const NIC: &str = "nscaptest0";
    const SOL_XDP: u64 = 283;
    const XDP_UMEM_REG: u64 = 4;
    const XDP_UMEM_FILL_RING: u64 = 5;

    fn accept(_: &[u8], _: narf_net::TxMeta) -> Result<(), ()> {
        Ok(())
    }
    struct Nic;
    impl Drop for Nic {
        fn drop(&mut self) {
            narf_net::iface::unregister(NIC);
        }
    }
    /// A bypass socket with its rings made.
    fn ready(family: u64) -> Result<u64, &'static str> {
        let fd = open(family, 0)?;
        let mut reg = [0u8; 32];
        reg[8..16].copy_from_slice(&8192u64.to_ne_bytes());
        reg[16..20].copy_from_slice(&2048u32.to_ne_bytes());
        if setsockopt(fd, SOL_XDP, XDP_UMEM_REG, &reg) != 0
            || setsockopt(fd, SOL_XDP, XDP_UMEM_FILL_RING, &64u32.to_ne_bytes()) != 0
        {
            return Err("bypass socket setup failed");
        }
        Ok(fd)
    }
    /// `struct sockaddr_xdp`: copy mode, queue 0.
    fn by_index(ifindex: u32) -> [u8; 16] {
        let mut addr = [0u8; 16];
        addr[0..2].copy_from_slice(&(AF_XDP as u16).to_ne_bytes());
        addr[4..8].copy_from_slice(&ifindex.to_ne_bytes());
        addr
    }
    /// The native form, which carries the device's name.
    fn by_name(name: &str) -> [u8; 24] {
        let mut addr = [0u8; 24];
        addr[0..2].copy_from_slice(&(AF_BYPASS as u16).to_ne_bytes());
        addr[8..8 + name.len()].copy_from_slice(name.as_bytes());
        addr
    }

    with_setup(|| {
        narf_net::iface::register_loopback_iface();
        narf_net::iface::register(NIC, [2, 0, 0, 0, 0x4e, 1], accept);
        let _nic = Nic;
        let ifindex = narf_net::iface::ifindex_of(NIC).ok_or("NIC has no ifindex")?;
        let outer = ready(AF_XDP)?;
        if sys(Syscall::Unshare, a0(CLONE_NEWNET)) != 0 {
            return Err("unshare(CLONE_NEWNET)");
        }
        let ns = crate::namespaces::current_net_ns(FAKE_TASK)
            .ok_or("no private network namespace")?
            .id();
        for family in [AF_XDP, AF_BYPASS] {
            let inner = ready(family)?;
            if bind(inner, &by_index(ifindex)) != ENODEV || bind(inner, &by_name(NIC)) != ENODEV {
                return Err("a device of another network namespace is not ENODEV");
            }
            if bind(inner, &by_index(1)) != 0 {
                return Err("binding to the namespace's own lo failed");
            }
            // Ethernet, then a 20-byte IPv4 header with no payload.
            let mut frame = [0u8; 34];
            frame[12] = 0x08;
            frame[14] = 0x45;
            frame[17] = 20;
            // The claim's fill ring is empty, so what it takes is dropped.
            if classify_after_xdp_on(ns, "lo", &frame, None) != Verdict::Dropped
                || classify_after_xdp_on(0, "lo", &frame, None) != Verdict::PassThrough
            {
                return Err("the socket's lo is not the lo of its own namespace");
            }
            close(inner);
        }
        if bind(outer, &by_index(ifindex)) != 0 {
            return Err("a socket could not bind in the namespace it was made in");
        }
        close(outer);
        Ok(())
    })
}
#[cfg(feature = "container")]
kernel_test_in!(
    "syscall_abi",
    smoke_abi_xdp_bind_uses_the_sockets_net_namespace
);
