// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Related Linux source: net/xdp/xsk.c (xsk_create, xsk_bind),
// net/netlink/af_netlink.c (netlink_allowed, netlink_bind,
// netlink_setsockopt), kernel/audit.c (audit_multicast_bind),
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
