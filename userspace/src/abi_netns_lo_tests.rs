// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Linux syscall ABI conformance — a network namespace's own `lo`.
//!
//! `setup_net` runs every pernet init for a new namespace, and
//! `loopback_net_init` (drivers/net/loopback.c) registers that namespace's
//! `lo` at LOOPBACK_IFINDEX (1). `register_netdevice` leaves it down with no
//! address (`gen_lo_setup`: `dev->flags = IFF_LOOPBACK`). Inside the
//! namespace, the device ioctls (`dev_ioctl`) and rtnetlink resolve devices
//! with `__dev_get_by_name(net, ...)` / `__dev_get_by_index(net, ...)` over
//! that namespace only.
//!
//! bubblewrap's `--unshare-net` (`network.c` `loopback_setup`) depends on
//! exactly that: `if_nametoindex("lo")` (SIOCGIFINDEX on an AF_UNIX
//! datagram socket, glibc `__opensock`), then RTM_NEWADDR 127.0.0.1/8 with
//! NLM_F_CREATE | NLM_F_EXCL | NLM_F_ACK, then RTM_NEWLINK IFF_UP with
//! NLM_F_ACK, each acknowledged with error 0 to the bound port id.
use crate::abi_test_support::*;
use narf_lib::tcb_arena::TcbArc;

use alloc::string::String;

const AF_UNIX: u64 = 1;
const AF_INET: u64 = 2;
const AF_NETLINK: u64 = 16;
const SOCK_DGRAM: u64 = 2;
const SOCK_RAW: u64 = 3;
const SOCK_CLOEXEC: u64 = 0o2000000;
const NETLINK_ROUTE: u64 = 0;
const MSG_DONTWAIT: u64 = 0x40;
const CLONE_NEWNET: u64 = 0x4000_0000;

const SIOCGIFNAME: u64 = 0x8910;
const SIOCGIFFLAGS: u64 = 0x8913;
const SIOCSIFFLAGS: u64 = 0x8914;
const SIOCGIFADDR: u64 = 0x8915;
const SIOCSIFADDR: u64 = 0x8916;
const SIOCGIFNETMASK: u64 = 0x891b;
const SIOCSIFNETMASK: u64 = 0x891c;
const SIOCGIFINDEX: u64 = 0x8933;
const SIOCGIFTXQLEN: u64 = 0x8942;

const IFF_UP: u32 = 0x1;
const IFF_LOOPBACK: u32 = 0x8;
const IFF_RUNNING: u32 = 0x40;

const RTM_NEWLINK: u16 = 16;
const RTM_GETLINK: u16 = 18;
const RTM_NEWADDR: u16 = 20;
const RTM_GETADDR: u16 = 22;
const RTM_NEWROUTE: u16 = 24;
const RTM_GETROUTE: u16 = 26;
const RTA_DST: u16 = 1;
const RTA_OIF: u16 = 4;
const RT_TABLE_MAIN: u8 = 254;
const RTPROT_BOOT: u8 = 3;
const RT_SCOPE_LINK: u8 = 253;
const RTN_UNICAST: u8 = 1;
const NLMSG_ERROR: u16 = 2;
const NLMSG_DONE: u16 = 3;
const NLMSG_HDRLEN: usize = 16;
const NLM_F_REQUEST: u16 = 0x01;
const NLM_F_ACK: u16 = 0x04;
const NLM_F_DUMP: u16 = 0x300;
const NLM_F_EXCL: u16 = 0x200;
const NLM_F_CREATE: u16 = 0x400;
const IFLA_IFNAME: u16 = 3;
const IFA_ADDRESS: u16 = 1;
const IFA_LOCAL: u16 = 2;
const IFA_F_PERMANENT: u8 = 0x80;
const RT_SCOPE_HOST: u8 = 254;
const RTNL_AF_UNSPEC: u8 = 0;
const RTNL_AF_INET: u8 = 2;
const RTNL_AF_INET6: u8 = 10;

const LOOPBACK: [u8; 4] = [127, 0, 0, 1];
const LOOPBACK6: [u8; 16] = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];

fn sys(n: Syscall, args: SyscallArgs) -> Option<i64> {
    call(n.raw(), args)
}

fn expect(cond: bool, msg: &'static str) -> Result<(), &'static str> {
    if cond {
        Ok(())
    } else {
        Err(msg)
    }
}

fn open(domain: u64, kind: u64, proto: u64) -> Result<u64, &'static str> {
    match sys(Syscall::SocketOpen, a2(domain, kind, proto)) {
        Some(fd) if fd >= 0 => Ok(fd as u64),
        _ => Err("socket() failed"),
    }
}

fn close(fd: u64) {
    let _ = sys(Syscall::Close, a0(fd));
}

/// A 40-byte `struct ifreq` naming `name`.
fn ifreq(name: &str) -> [u8; 40] {
    let mut ifr = [0u8; 40];
    ifr[..name.len()].copy_from_slice(name.as_bytes());
    ifr
}

/// `if_nametoindex`: SIOCGIFINDEX; the errno on failure.
fn ifindex(fd: u64, name: &str) -> Result<i32, i64> {
    let mut ifr = ifreq(name);
    match sys(
        Syscall::Ioctl,
        a2(fd, SIOCGIFINDEX, ifr.as_mut_ptr() as u64),
    ) {
        Some(0) => Ok(i32::from_ne_bytes(ifr[16..20].try_into().unwrap())),
        Some(e) => Err(e),
        None => Err(i64::MIN),
    }
}

/// SIOCGIFFLAGS: `ifr_flags` (a short); the errno on failure.
fn ifflags(fd: u64, name: &str) -> Result<u32, i64> {
    let mut ifr = ifreq(name);
    match sys(
        Syscall::Ioctl,
        a2(fd, SIOCGIFFLAGS, ifr.as_mut_ptr() as u64),
    ) {
        Some(0) => Ok(u32::from(u16::from_ne_bytes([ifr[16], ifr[17]]))),
        Some(e) => Err(e),
        None => Err(i64::MIN),
    }
}

/// SIOCSIFFLAGS with `flags` as `ifr_flags`.
fn set_ifflags(fd: u64, name: &str, flags: u32) -> Option<i64> {
    let mut ifr = ifreq(name);
    ifr[16..18].copy_from_slice(&(flags as u16).to_ne_bytes());
    sys(
        Syscall::Ioctl,
        a2(fd, SIOCSIFFLAGS, ifr.as_mut_ptr() as u64),
    )
}

/// `if_indextoname`: SIOCGIFNAME; the errno on failure.
fn ifname(fd: u64, index: i32) -> Result<String, i64> {
    let mut ifr = [0u8; 40];
    ifr[16..20].copy_from_slice(&index.to_ne_bytes());
    match sys(Syscall::Ioctl, a2(fd, SIOCGIFNAME, ifr.as_mut_ptr() as u64)) {
        Some(0) => {
            let end = ifr[..16].iter().position(|b| *b == 0).unwrap_or(16);
            Ok(String::from_utf8_lossy(&ifr[..end]).into_owned())
        }
        Some(e) => Err(e),
        None => Err(i64::MIN),
    }
}

/// bubblewrap `rtnl_setup`: a NETLINK_ROUTE socket bound to port id
/// `getpid()`. Returns the fd and that port id.
fn open_route() -> Result<(u64, u32), &'static str> {
    let fd = open(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, NETLINK_ROUTE)?;
    let pid = sys(Syscall::GetPid, a0(0)).ok_or("getpid")? as u32;
    let mut sa = [0u8; 12];
    sa[0..2].copy_from_slice(&(AF_NETLINK as u16).to_ne_bytes());
    sa[4..8].copy_from_slice(&pid.to_ne_bytes());
    expect(
        sys(Syscall::SocketBind, a2(fd, sa.as_ptr() as u64, 12)) == Some(0),
        "bind(sockaddr_nl { nl_pid = getpid() })",
    )?;
    Ok((fd, pid))
}

fn push_attr(body: &mut alloc::vec::Vec<u8>, kind: u16, payload: &[u8]) {
    body.resize((body.len() + 3) & !3, 0);
    body.extend_from_slice(&((4 + payload.len()) as u16).to_ne_bytes());
    body.extend_from_slice(&kind.to_ne_bytes());
    body.extend_from_slice(payload);
    body.resize((body.len() + 3) & !3, 0);
}

fn rtnl_request(msg_type: u16, flags: u16, seq: u32, body: &[u8]) -> alloc::vec::Vec<u8> {
    let len = NLMSG_HDRLEN + body.len();
    let mut m = alloc::vec::Vec::with_capacity((len + 3) & !3);
    m.extend_from_slice(&(len as u32).to_ne_bytes());
    m.extend_from_slice(&msg_type.to_ne_bytes());
    m.extend_from_slice(&flags.to_ne_bytes());
    m.extend_from_slice(&seq.to_ne_bytes());
    m.extend_from_slice(&0u32.to_ne_bytes());
    m.extend_from_slice(body);
    m.resize((len + 3) & !3, 0);
    m
}

/// Send `req`; return every message queued in reply, split out of however
/// many datagrams carry them.
fn exchange(fd: u64, req: &[u8]) -> Result<alloc::vec::Vec<alloc::vec::Vec<u8>>, &'static str> {
    let mut args = a3(fd, req.as_ptr() as u64, req.len() as u64, 0);
    args.arg4 = 0;
    args.arg5 = 0;
    expect(
        sys(Syscall::SocketSend, args) == Some(req.len() as i64),
        "rtnetlink send did not consume the request",
    )?;
    let mut out = alloc::vec::Vec::new();
    for _ in 0..512 {
        let mut buf = alloc::vec![0u8; 8192];
        let n = match sys(
            Syscall::SocketRecv,
            a3(fd, buf.as_mut_ptr() as u64, buf.len() as u64, MSG_DONTWAIT),
        ) {
            Some(n) if n == EAGAIN => return Ok(out),
            Some(n) if n >= NLMSG_HDRLEN as i64 => n as usize,
            _ => return Err("rtnetlink recv failed"),
        };
        let mut off = 0;
        while off + NLMSG_HDRLEN <= n {
            let len = u32::from_ne_bytes(buf[off..off + 4].try_into().unwrap()) as usize;
            if len < NLMSG_HDRLEN || off + len > n {
                return Err("malformed rtnetlink reply");
            }
            out.push(buf[off..off + len].to_vec());
            off += (len + 3) & !3;
        }
    }
    Err("rtnetlink reply stream did not drain")
}

fn msg_type(m: &[u8]) -> u16 {
    u16::from_ne_bytes([m[4], m[5]])
}

fn msg_seq(m: &[u8]) -> u32 {
    u32::from_ne_bytes(m[8..12].try_into().unwrap())
}

fn msg_pid(m: &[u8]) -> u32 {
    u32::from_ne_bytes(m[12..16].try_into().unwrap())
}

/// The attribute `kind` in `m` after a `fixed`-byte family header.
fn attr(m: &[u8], fixed: usize, kind: u16) -> Option<&[u8]> {
    let mut off = NLMSG_HDRLEN + fixed;
    while off + 4 <= m.len() {
        let len = u16::from_ne_bytes([m[off], m[off + 1]]) as usize;
        let k = u16::from_ne_bytes([m[off + 2], m[off + 3]]) & 0x3fff;
        if len < 4 || off + len > m.len() {
            return None;
        }
        if k == kind {
            return Some(&m[off + 4..off + len]);
        }
        off += (len + 3) & !3;
    }
    None
}

/// bubblewrap `rtnl_read_reply`: the request's one reply must be the
/// NLMSG_ERROR for its sequence number, addressed to the bound port id
/// `pid`. Returns `nlmsgerr.error`.
fn ack_error(replies: &[alloc::vec::Vec<u8>], seq: u32, pid: u32) -> Result<i32, &'static str> {
    let [ack] = replies else {
        return Err("a doit request was not answered by exactly one message");
    };
    expect(msg_type(ack) == NLMSG_ERROR, "the reply is not NLMSG_ERROR")?;
    expect(
        msg_seq(ack) == seq,
        "the ACK carries another sequence number",
    )?;
    expect(
        msg_pid(ack) == pid,
        "the ACK is not addressed to the bound port id",
    )?;
    Ok(i32::from_ne_bytes(ack[16..20].try_into().unwrap()))
}

/// A 16-byte `struct sockaddr_in`.
fn sockaddr_in(addr: [u8; 4], port: u16) -> [u8; 16] {
    let mut sa = [0u8; 16];
    sa[0..2].copy_from_slice(&(AF_INET as u16).to_ne_bytes());
    sa[2..4].copy_from_slice(&port.to_be_bytes());
    sa[4..8].copy_from_slice(&addr);
    sa
}

/// RTM_GETLINK dump: `(ifindex, name, ifi_flags)` per link.
fn dump_links(fd: u64, seq: u32) -> Result<alloc::vec::Vec<(i32, String, u32)>, &'static str> {
    let replies = exchange(
        fd,
        &rtnl_request(RTM_GETLINK, NLM_F_REQUEST | NLM_F_DUMP, seq, &[0u8; 16]),
    )?;
    let mut links = alloc::vec::Vec::new();
    for m in &replies {
        match msg_type(m) {
            RTM_NEWLINK => {
                let index = i32::from_ne_bytes(m[20..24].try_into().unwrap());
                let flags = u32::from_ne_bytes(m[24..28].try_into().unwrap());
                let name = attr(m, 16, IFLA_IFNAME).ok_or("no IFLA_IFNAME")?;
                let end = name.iter().position(|b| *b == 0).unwrap_or(name.len());
                let name = String::from_utf8_lossy(&name[..end]).into_owned();
                links.push((index, name, flags));
            }
            NLMSG_DONE => return Ok(links),
            _ => return Err("RTM_GETLINK dump carried an unexpected message"),
        }
    }
    Err("RTM_GETLINK dump did not end with NLMSG_DONE")
}

/// One RTM_GETADDR dump entry: `(ifindex, prefixlen, address)`.
type AddrEntry = (u32, u8, alloc::vec::Vec<u8>);

/// RTM_GETADDR dump for `family`, one [`AddrEntry`] per entry.
fn dump_addrs(fd: u64, seq: u32, family: u8) -> Result<alloc::vec::Vec<AddrEntry>, &'static str> {
    let mut body = [0u8; 8];
    body[0] = family;
    let replies = exchange(
        fd,
        &rtnl_request(RTM_GETADDR, NLM_F_REQUEST | NLM_F_DUMP, seq, &body),
    )?;
    let mut addrs = alloc::vec::Vec::new();
    for m in &replies {
        match msg_type(m) {
            RTM_NEWADDR => {
                let index = u32::from_ne_bytes(m[20..24].try_into().unwrap());
                let address = attr(m, 8, IFA_LOCAL)
                    .or_else(|| attr(m, 8, IFA_ADDRESS))
                    .ok_or("RTM_NEWADDR without an address")?;
                addrs.push((index, m[17], address.to_vec()));
            }
            NLMSG_DONE => return Ok(addrs),
            _ => return Err("RTM_GETADDR dump carried an unexpected message"),
        }
    }
    Err("RTM_GETADDR dump did not end with NLMSG_DONE")
}

/// RTM_GETROUTE dump for `family`: how many routes it lists.
fn dump_routes(fd: u64, seq: u32, family: u8) -> Result<usize, &'static str> {
    let mut body = [0u8; 12];
    body[0] = family;
    let replies = exchange(
        fd,
        &rtnl_request(RTM_GETROUTE, NLM_F_REQUEST | NLM_F_DUMP, seq, &body),
    )?;
    let mut routes = 0;
    for m in &replies {
        match msg_type(m) {
            RTM_NEWROUTE => routes += 1,
            NLMSG_DONE => return Ok(routes),
            _ => return Err("RTM_GETROUTE dump carried an unexpected message"),
        }
    }
    Err("RTM_GETROUTE dump did not end with NLMSG_DONE")
}

fn initial_lo_up() -> bool {
    narf_net::iface::lookup_in(0, "lo").is_some_and(|lo| lo.link_up)
}

/// A fresh network namespace has its own `lo`: ifindex 1, `IFF_LOOPBACK`
/// only (down, so neither IFF_UP nor IFF_RUNNING; a loopback device has no
/// IFF_MULTICAST), and no IPv4 address. SIOCGIFINDEX / SIOCGIFFLAGS /
/// SIOCGIFNAME and the RTM_GETLINK / RTM_GETADDR dumps all agree, and the
/// initial namespace's `lo` stays up.
fn smoke_abi_netns_lo_new_namespace_has_down_loopback() -> TestResult {
    with_setup(|| {
        narf_net::iface::register_loopback_iface();
        expect(
            sys(Syscall::Unshare, a0(CLONE_NEWNET)) == Some(0),
            "unshare(CLONE_NEWNET)",
        )?;
        // glibc `__opensock`: the first socket family that opens, AF_UNIX.
        let unix = open(AF_UNIX, SOCK_DGRAM | SOCK_CLOEXEC, 0)?;
        expect(
            ifindex(unix, "lo") == Ok(1),
            "SIOCGIFINDEX(lo) in a new network namespace is not ifindex 1",
        )?;
        expect(
            ifflags(unix, "lo") == Ok(IFF_LOOPBACK),
            "a new network namespace's lo is not IFF_LOOPBACK and down",
        )?;
        expect(
            ifname(unix, 1).as_deref() == Ok("lo"),
            "SIOCGIFNAME(1) in a new network namespace is not lo",
        )?;
        let (route, _) = open_route()?;
        let links = dump_links(route, 1)?;
        expect(
            links.len() == 1 && links[0].0 == 1 && links[0].1 == "lo",
            "a new network namespace's RTM_GETLINK dump is not exactly lo at ifindex 1",
        )?;
        expect(
            links[0].2 & (IFF_UP | IFF_RUNNING) == 0 && links[0].2 & IFF_LOOPBACK != 0,
            "RTM_GETLINK reports a new network namespace's lo up",
        )?;
        expect(
            dump_addrs(route, 2, RTNL_AF_INET)?.is_empty(),
            "a new network namespace's lo has an IPv4 address before it is configured",
        )?;
        expect(initial_lo_up(), "the initial namespace's lo went down")?;
        close(route);
        close(unix);
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/netns-lo",
    smoke_abi_netns_lo_new_namespace_has_down_loopback
);

/// bubblewrap `loopback_setup` (`network.c`) in a namespace made by
/// unshare(CLONE_NEWNET): `if_nametoindex("lo")`, RTM_NEWADDR 127.0.0.1/8
/// (IFA_F_PERMANENT, RT_SCOPE_HOST, NLM_F_CREATE | NLM_F_EXCL | NLM_F_ACK)
/// and RTM_NEWLINK IFF_UP (NLM_F_ACK), each ACKed with 0 to the port id the
/// socket bound. Both act on that namespace's `lo`: `inet_rtm_newaddr`
/// finds no matching address there, and NETDEV_UP's own 127.0.0.1/8
/// (`inetdev_event`) is the same address, not a second one. The device stays
/// configured across SIOCSIFFLAGS down/up (IPv4 addresses survive
/// NETDEV_DOWN), the initial namespace's `lo` is untouched, and a UDP
/// datagram to 127.0.0.1 is delivered inside the namespace.
fn smoke_abi_netns_lo_bwrap_loopback_setup() -> TestResult {
    with_setup(|| {
        narf_net::iface::register_loopback_iface();
        let initial_lo_addrs = narf_net::iface::get_addrs("lo");
        expect(
            sys(Syscall::Unshare, a0(CLONE_NEWNET)) == Some(0),
            "unshare(CLONE_NEWNET)",
        )?;
        let unix = open(AF_UNIX, SOCK_DGRAM | SOCK_CLOEXEC, 0)?;
        let lo = ifindex(unix, "lo").map_err(|_| "if_nametoindex(lo)")?;
        let (route, pid) = open_route()?;

        let mut addr = alloc::vec![RTNL_AF_INET, 8, IFA_F_PERMANENT, RT_SCOPE_HOST];
        addr.extend_from_slice(&(lo as u32).to_ne_bytes());
        push_attr(&mut addr, IFA_LOCAL, &LOOPBACK);
        push_attr(&mut addr, IFA_ADDRESS, &LOOPBACK);
        let flags = NLM_F_REQUEST | NLM_F_CREATE | NLM_F_EXCL | NLM_F_ACK;
        let replies = exchange(route, &rtnl_request(RTM_NEWADDR, flags, 10, &addr))?;
        expect(
            ack_error(&replies, 10, pid)? == 0,
            "loopback: Failed RTM_NEWADDR",
        )?;

        let mut link = alloc::vec![RTNL_AF_UNSPEC, 0, 0, 0];
        link.extend_from_slice(&lo.to_ne_bytes());
        link.extend_from_slice(&IFF_UP.to_ne_bytes()); // ifi_flags
        link.extend_from_slice(&IFF_UP.to_ne_bytes()); // ifi_change
        let replies = exchange(
            route,
            &rtnl_request(RTM_NEWLINK, NLM_F_REQUEST | NLM_F_ACK, 11, &link),
        )?;
        expect(
            ack_error(&replies, 11, pid)? == 0,
            "loopback: Failed RTM_NEWLINK",
        )?;
        expect(
            ifflags(unix, "lo") == Ok(IFF_LOOPBACK | IFF_UP | IFF_RUNNING),
            "lo is not up and running after RTM_NEWLINK IFF_UP",
        )?;
        let addrs = dump_addrs(route, 12, RTNL_AF_INET)?;
        expect(
            addrs.len() == 1 && addrs[0] == (1, 8, LOOPBACK.to_vec()),
            "lo does not hold exactly 127.0.0.1/8 after loopback_setup",
        )?;
        // Now the address exists: `inet_rtm_newaddr` with NLM_F_EXCL is EEXIST.
        let replies = exchange(route, &rtnl_request(RTM_NEWADDR, flags, 13, &addr))?;
        expect(
            i64::from(ack_error(&replies, 13, pid)?) == EEXIST,
            "a second exclusive RTM_NEWADDR 127.0.0.1/8 was not EEXIST",
        )?;

        // `dev_change_flags` through SIOCSIFFLAGS reaches the same device.
        expect(
            set_ifflags(unix, "lo", 0) == Some(0),
            "SIOCSIFFLAGS(lo, 0) failed",
        )?;
        expect(
            ifflags(unix, "lo") == Ok(IFF_LOOPBACK),
            "SIOCSIFFLAGS did not take the namespace's lo down",
        )?;
        expect(
            initial_lo_up(),
            "taking a namespace's lo down took the initial namespace's lo down",
        )?;
        expect(
            dump_addrs(route, 14, RTNL_AF_INET)? == addrs,
            "lo lost 127.0.0.1/8 going down",
        )?;
        expect(
            set_ifflags(unix, "lo", IFF_UP) == Some(0),
            "SIOCSIFFLAGS(lo, IFF_UP) failed",
        )?;
        expect(
            ifflags(unix, "lo") == Ok(IFF_LOOPBACK | IFF_UP | IFF_RUNNING),
            "SIOCSIFFLAGS did not bring the namespace's lo back up",
        )?;
        expect(
            narf_net::iface::get_addrs("lo") == initial_lo_addrs,
            "the namespace's lo configuration changed the initial namespace's lo",
        )?;

        // A UDP datagram over 127.0.0.1 stays inside the namespace.
        let rx = open(AF_INET, SOCK_DGRAM, 0)?;
        let to = sockaddr_in(LOOPBACK, 47011);
        expect(
            sys(Syscall::SocketBind, a2(rx, to.as_ptr() as u64, 16)) == Some(0),
            "bind(127.0.0.1:47011) in the namespace",
        )?;
        let tx = open(AF_INET, SOCK_DGRAM, 0)?;
        let payload = b"netns-lo";
        let send = SyscallArgs {
            arg0: tx,
            arg1: payload.as_ptr() as u64,
            arg2: payload.len() as u64,
            arg3: 0,
            arg4: to.as_ptr() as u64,
            arg5: 16,
        };
        expect(
            sys(Syscall::SocketSend, send) == Some(payload.len() as i64),
            "sendto(127.0.0.1:47011) in the namespace",
        )?;
        let mut buf = [0u8; 32];
        expect(
            sys(
                Syscall::SocketRecv,
                a3(rx, buf.as_mut_ptr() as u64, buf.len() as u64, MSG_DONTWAIT),
            ) == Some(payload.len() as i64)
                && &buf[..payload.len()] == payload,
            "the datagram to 127.0.0.1 was not delivered inside the namespace",
        )?;
        for fd in [tx, rx, route, unix] {
            close(fd);
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/netns-lo",
    smoke_abi_netns_lo_bwrap_loopback_setup
);

fn outer_send(_frame: &[u8], _meta: narf_net::TxMeta) -> Result<(), ()> {
    Ok(())
}

const OUTER_V4: [u8; 4] = [10, 77, 0, 1];
const OUTER_V6: [u8; 16] = [0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x77, 0x01];

fn ipv4_ifreq(fd: u64, name: &str, cmd: u64, value: [u8; 4]) -> Result<[u8; 4], i64> {
    let mut ifr = ifreq(name);
    ifr[16..32].copy_from_slice(&sockaddr_in(value, 0));
    match sys(Syscall::Ioctl, a2(fd, cmd, ifr.as_mut_ptr() as u64)) {
        Some(0) if ifr[16..18] == (AF_INET as u16).to_ne_bytes() => {
            Ok(ifr[20..24].try_into().unwrap())
        }
        Some(e) => Err(e),
        None => Err(i64::MIN),
    }
}

/// BusyBox ifconfig sets the address before the mask. Keep the connected
/// route, source address, and both readback interfaces in agreement.
fn smoke_abi_netns_ifconfig_ipv4() -> TestResult {
    with_setup(|| {
        let dev = narf_net::iface::register("ifcfg%d", [2, 0, 0, 0x77, 0, 2], outer_send);
        narf_net::iface::set_link_state(&dev, true);
        let result = (|| {
            let fd = open(AF_INET, SOCK_DGRAM, 0)?;
            let mut ifr = ifreq(&dev);
            let device = narf_net::iface::lookup(&dev).ok_or("missing test device")?;
            expect(
                sys(
                    Syscall::Ioctl,
                    a2(fd, SIOCGIFTXQLEN, ifr.as_mut_ptr() as u64),
                ) == Some(0)
                    && ifr[16..20] == device.tx_queue_len.to_ne_bytes(),
                "ip addr could not read the transmit queue length",
            )?;
            let request = |cmd, value| ipv4_ifreq(fd, &dev, cmd, value);
            let mask = [255, 255, 255, 128];
            let full = crate::handlers::CAP_FULL_SET;
            crate::handlers::__test_set_caps(
                FAKE_TASK,
                full & !(1 << crate::handlers::CAP_NET_ADMIN),
                full,
            );
            let denied = request(SIOCSIFADDR, OUTER_V4) == Err(EPERM)
                && ipv4_ifreq(fd, "absent0", SIOCSIFNETMASK, mask) == Err(EPERM);
            crate::handlers::__test_set_caps(FAKE_TASK, full, full);
            expect(
                denied,
                "IPv4 setters must check CAP_NET_ADMIN before lookup",
            )?;
            expect(
                request(SIOCSIFNETMASK, mask) == Err(EADDRNOTAVAIL),
                "netmask without address",
            )?;
            expect(
                request(SIOCSIFADDR, OUTER_V4).is_ok()
                    && request(SIOCGIFNETMASK, [0; 4]) == Ok([255, 0, 0, 0]),
                "initial class A prefix",
            )?;
            expect(
                request(SIOCSIFNETMASK, mask).is_ok()
                    && request(SIOCSIFNETMASK, [255, 0, 255, 0]) == Err(EINVAL)
                    && request(SIOCSIFADDR, OUTER_V4).is_ok()
                    && request(SIOCGIFNETMASK, [0; 4]) == Ok(mask),
                "mask lost on error or repeated address",
            )?;
            let routes = narf_net::route::route_list();
            let mut ours = routes.iter().filter(|r| r.iface == dev);
            expect(
                ours.next().is_some_and(|r| {
                    r.dst.prefix_len == 25
                        && r.dst.addr.0 == [10, 77, 0, 0]
                        && r.src_hint.map(|ip| ip.0) == Some(OUTER_V4)
                }) && ours.next().is_none(),
                "expected only the new connected route",
            )?;
            let second = [10, 77, 0, 2];
            narf_net::iface::add_addr(&dev, second, 25);
            let new = [192, 0, 2, 9];
            expect(
                request(SIOCSIFADDR, new).is_ok()
                    && request(SIOCGIFADDR, [0; 4]) == Ok(new)
                    && narf_net::iface::get_addrs(&dev) == [(narf_net::ipv4::Ipv4Addr(new), 24)],
                "the secondary address did not go with the primary one",
            )?;
            use narf_lib::sysctl::ipv4_conf::{set_device, Key};
            set_device(&dev, Key::PromoteSecondaries, 1);
            let second = [192, 0, 2, 10];
            narf_net::iface::add_addr(&dev, second, 24);
            expect(
                request(SIOCSIFADDR, [0; 4]).is_ok() && request(SIOCGIFADDR, [0; 4]) == Ok(second),
                "clearing did not promote the secondary",
            )?;
            close(fd);
            Ok(())
        })();
        crate::handlers::__test_caps_reset();
        narf_net::iface::unregister(&dev);
        result
    })
}
kernel_test_in!("syscall_abi/netns-lo", smoke_abi_netns_ifconfig_ipv4);

fn smoke_abi_netns_lo_ipv4_ifreq() -> TestResult {
    with_setup(|| {
        narf_net::iface::register_loopback_iface();
        let outer = open(AF_INET, SOCK_DGRAM, 0)?;
        expect(
            sys(Syscall::Unshare, a0(CLONE_NEWNET)) == Some(0),
            "unshare(CLONE_NEWNET)",
        )?;
        let inner = open(AF_INET, SOCK_DGRAM, 0)?;
        let (route, _) = open_route()?;
        let addr = [127, 0, 0, 2];
        expect(
            ipv4_ifreq(inner, "lo", SIOCGIFADDR, [0; 4]) == Err(EADDRNOTAVAIL)
                && ipv4_ifreq(inner, "lo", SIOCSIFADDR, addr).is_ok()
                && ipv4_ifreq(inner, "lo", SIOCSIFNETMASK, [255, 255, 0, 0]).is_ok(),
            "could not configure the namespace loopback",
        )?;
        expect(
            dump_addrs(route, 1, RTNL_AF_INET)? == [(1, 16, addr.to_vec())]
                && ipv4_ifreq(outer, "lo", SIOCGIFADDR, [0; 4]) == Ok(LOOPBACK),
            "ifreq and rtnetlink disagree or initial lo changed",
        )?;
        close(route);
        close(inner);
        close(outer);
        Ok(())
    })
}
kernel_test_in!("syscall_abi/netns-lo", smoke_abi_netns_lo_ipv4_ifreq);

/// The initial namespace's devices are not part of a new namespace: an
/// Ethernet device registered there, with an IPv4 and an IPv6 address, is
/// unknown to SIOCGIFINDEX and SIOCGIFNAME inside it (`dev_get_by_name_rcu`
/// / `dev_get_by_index_rcu` over the socket's `net`), and absent from its
/// RTM_GETLINK, RTM_GETADDR (both families) and RTM_GETROUTE dumps. The
/// namespace's down `lo` has no address and no route either. Once
/// `loopback_setup` brings it up, its only IPv6 address is `::1/128`
/// (`init_loopback`).
fn smoke_abi_netns_lo_outer_devices_are_invisible() -> TestResult {
    with_setup(|| {
        narf_net::iface::register_loopback_iface();
        let outer = narf_net::iface::register("nslo%d", [0x02, 0, 0, 0x77, 0, 1], outer_send);
        narf_net::iface::add_addr(&outer, OUTER_V4, 24);
        narf_net::ipv6::addrs::add_in(
            0,
            narf_net::ipv6::addrs::Ipv6IfAddr {
                iface: outer.clone(),
                addr: OUTER_V6,
                prefix_len: 64,
                state: narf_net::ipv6::addrs::AddrState::Preferred,
                scope: narf_net::ipv6::addrs::scope_of(&OUTER_V6),
                preferred_deadline_ns: u64::MAX,
                valid_deadline_ns: u64::MAX,
                temporary: false,
            },
        );
        let result = (|| {
            let outer_index = narf_net::iface::ifindex_of(&outer).ok_or("outer ifindex")?;
            expect(
                sys(Syscall::Unshare, a0(CLONE_NEWNET)) == Some(0),
                "unshare(CLONE_NEWNET)",
            )?;
            let unix = open(AF_UNIX, SOCK_DGRAM | SOCK_CLOEXEC, 0)?;
            expect(
                ifindex(unix, &outer) == Err(ENODEV),
                "SIOCGIFINDEX found an initial-namespace device in a new namespace",
            )?;
            expect(
                ifname(unix, outer_index as i32) == Err(ENODEV),
                "SIOCGIFNAME named an initial-namespace device in a new namespace",
            )?;
            let (route, pid) = open_route()?;
            expect(
                dump_links(route, 20)?.iter().all(|link| link.0 == 1),
                "RTM_GETLINK in a new namespace lists another namespace's device",
            )?;
            expect(
                dump_addrs(route, 21, RTNL_AF_INET)?.is_empty(),
                "RTM_GETADDR(AF_INET) in a new namespace lists an address",
            )?;
            expect(
                dump_addrs(route, 22, RTNL_AF_INET6)?.is_empty(),
                "RTM_GETADDR(AF_INET6) in a new namespace lists an address before lo is up",
            )?;
            expect(
                dump_routes(route, 23, RTNL_AF_INET)? == 0,
                "RTM_GETROUTE(AF_INET) in a new namespace lists a route before lo is up",
            )?;

            let mut link = alloc::vec![RTNL_AF_UNSPEC, 0, 0, 0];
            link.extend_from_slice(&1i32.to_ne_bytes());
            link.extend_from_slice(&IFF_UP.to_ne_bytes()); // ifi_flags
            link.extend_from_slice(&IFF_UP.to_ne_bytes()); // ifi_change
            let replies = exchange(
                route,
                &rtnl_request(RTM_NEWLINK, NLM_F_REQUEST | NLM_F_ACK, 24, &link),
            )?;
            expect(
                ack_error(&replies, 24, pid)? == 0,
                "RTM_NEWLINK IFF_UP on a new namespace's lo",
            )?;
            let addrs6 = dump_addrs(route, 25, RTNL_AF_INET6)?;
            expect(
                addrs6.len() == 1 && addrs6[0] == (1, 128, LOOPBACK6.to_vec()),
                "an up namespace lo's IPv6 addresses are not exactly ::1/128",
            )?;
            expect(
                dump_addrs(route, 26, RTNL_AF_INET)? == [(1, 8, LOOPBACK.to_vec())],
                "an up namespace lo's IPv4 addresses are not exactly 127.0.0.1/8",
            )?;
            expect(
                dump_routes(route, 27, RTNL_AF_INET)? > 0,
                "an up, configured namespace lo has no IPv4 route",
            )?;
            close(route);
            close(unix);
            Ok(())
        })();
        narf_net::ipv6::addrs::remove_in(0, &outer, &OUTER_V6);
        narf_net::iface::del_addr(&outer, OUTER_V4, 24);
        narf_net::iface::unregister(&outer);
        result
    })
}
kernel_test_in!(
    "syscall_abi/netns-lo",
    smoke_abi_netns_lo_outer_devices_are_invisible
);

/// `netif_change_flags` on the `lo` of a namespace: `SIOCSIFFLAGS` sets all the
/// flags that a program may set, and so does an `RTM_NEWLINK` whose
/// `ifi_change` is 0, unless its `ifi_flags` are as well.
fn smoke_abi_netns_lo_flags() -> TestResult {
    const IFF_DEBUG: u32 = 0x4;
    const IFF_PROMISC: u32 = 0x100;
    const IFF_BROADCAST: u32 = 0x2;
    with_setup(|| {
        expect(
            sys(Syscall::Unshare, a0(CLONE_NEWNET)) == Some(0),
            "unshare(CLONE_NEWNET)",
        )?;
        let unix = open(AF_UNIX, SOCK_DGRAM | SOCK_CLOEXEC, 0)?;
        let (route, pid) = open_route()?;
        let up = IFF_LOOPBACK | IFF_UP | IFF_RUNNING;
        expect(
            set_ifflags(unix, "lo", IFF_UP | IFF_PROMISC | IFF_BROADCAST) == Some(0)
                && ifflags(unix, "lo") == Ok(up | IFF_PROMISC),
            "SIOCSIFFLAGS did not set exactly the flags that can be set",
        )?;
        for (seq, flags, change, then) in [
            (31, 0, 0, up | IFF_PROMISC),
            (32, IFF_DEBUG, IFF_DEBUG, up | IFF_PROMISC | IFF_DEBUG),
            (33, IFF_UP, 0, up),
            (34, IFF_BROADCAST, 0, IFF_LOOPBACK),
        ] {
            let mut link = alloc::vec![RTNL_AF_UNSPEC, 0, 0, 0];
            link.extend_from_slice(&1i32.to_ne_bytes());
            link.extend_from_slice(&u32::to_ne_bytes(flags));
            link.extend_from_slice(&u32::to_ne_bytes(change));
            let replies = exchange(
                route,
                &rtnl_request(RTM_NEWLINK, NLM_F_REQUEST | NLM_F_ACK, seq, &link),
            )?;
            expect(
                ack_error(&replies, seq, pid)? == 0,
                "RTM_NEWLINK with flags for lo failed",
            )?;
            expect(
                ifflags(unix, "lo") == Ok(then),
                "RTM_NEWLINK did not combine ifi_flags and ifi_change as asked",
            )?;
        }
        close(route);
        close(unix);
        Ok(())
    })
}
kernel_test_in!("syscall_abi/netns-lo", smoke_abi_netns_lo_flags);

/// The shared device name `lo` never reaches across namespaces. In Linux,
/// RTM_NEWROUTE `dev lo` (RTA_OIF 1) from a new namespace resolves to that
/// namespace's own `lo` (`__dev_get_by_index(net, 1)`), and the route goes
/// into that namespace's FIB. Whatever the request's outcome, the initial
/// namespace's routing table must not change.
fn smoke_abi_netns_lo_route_on_lo_stays_in_namespace() -> TestResult {
    const DST: [u8; 4] = [198, 51, 100, 0];
    let leaked = || {
        narf_net::route::route_list_in(0)
            .iter()
            .any(|r| r.dst.addr.0 == DST && r.dst.prefix_len == 24)
    };
    with_setup(|| {
        narf_net::iface::register_loopback_iface();
        expect(
            !leaked(),
            "the test route already exists in the initial namespace",
        )?;
        expect(
            sys(Syscall::Unshare, a0(CLONE_NEWNET)) == Some(0),
            "unshare(CLONE_NEWNET)",
        )?;
        let (route, _) = open_route()?;
        // struct rtmsg: family, dst_len, src_len, tos, table, protocol,
        // scope, type, flags.
        let mut body = alloc::vec![
            RTNL_AF_INET,
            24,
            0,
            0,
            RT_TABLE_MAIN,
            RTPROT_BOOT,
            RT_SCOPE_LINK,
            RTN_UNICAST,
        ];
        body.extend_from_slice(&0u32.to_ne_bytes());
        push_attr(&mut body, RTA_DST, &DST);
        push_attr(&mut body, RTA_OIF, &1u32.to_ne_bytes());
        let flags = NLM_F_REQUEST | NLM_F_CREATE | NLM_F_EXCL | NLM_F_ACK;
        let _ = exchange(route, &rtnl_request(RTM_NEWROUTE, flags, 30, &body))?;
        let crossed = leaked();
        if crossed {
            narf_net::route::route_delete_in(
                0,
                narf_net::route::Ipv4Net {
                    addr: narf_net::ipv4::Ipv4Addr(DST),
                    prefix_len: 24,
                },
                "lo",
                narf_net::route::TABLE_MAIN,
            );
        }
        expect(
            !crossed,
            "RTM_NEWROUTE dev lo in a new namespace changed the initial namespace's routes",
        )?;
        close(route);
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/netns-lo",
    smoke_abi_netns_lo_route_on_lo_stays_in_namespace
);

/// `rtnl_link_get_net_capable`: `RTM_NEWLINK` makes the device in the network
/// namespace that `IFLA_NET_NS_FD` or `IFLA_NET_NS_PID` names. A namespace
/// that belongs to another user namespace is -EPERM, a file that is no network
/// namespace -EINVAL, no file -EBADF and no process -ESRCH. A process that has
/// exited has no network namespace (-ESRCH; `nsproxy` is NULL).
fn smoke_abi_netns_new_device_in_a_named_namespace() -> TestResult {
    use narf_net::netlink_route::link_ops::rtnl_link_ops_get;

    const CLONE_NEWUSER: u64 = 0x1000_0000;
    const IFLA_LINKINFO: u16 = 18;
    const IFLA_NET_NS_PID: u16 = 19;
    const IFLA_NET_NS_FD: u16 = 28;
    const DEV: &str = "nsnamed0";

    struct Dummy;
    impl Drop for Dummy {
        fn drop(&mut self) {
            if let Some(dellink) = rtnl_link_ops_get("dummy").and_then(|ops| ops.dellink) {
                let _ = dellink(DEV);
            }
        }
    }
    let new_dummy =
        |route: u64, pid: u32, seq: u32, net: (u16, u32)| -> Result<i32, &'static str> {
            let mut body = alloc::vec![0u8; 16];
            push_attr(&mut body, IFLA_IFNAME, b"nsnamed0\0");
            let mut info = alloc::vec::Vec::new();
            push_attr(&mut info, 1, b"dummy\0");
            push_attr(&mut body, IFLA_LINKINFO, &info);
            push_attr(&mut body, net.0, &net.1.to_ne_bytes());
            let flags = NLM_F_REQUEST | NLM_F_CREATE | NLM_F_EXCL | NLM_F_ACK;
            let request = rtnl_request(RTM_NEWLINK, flags, seq, &body);
            ack_error(&exchange(route, &request)?, seq, pid)
        };
    let ns_of_dev = || narf_net::iface::lookup(DEV).map(|dev| dev.net_ns_id);
    with_setup(|| {
        let _dummy = Dummy;
        let initial = crate::namespaces::initial_net_ns().clone();
        let ops: TcbArc<dyn narf_filesystem::FileOps> =
            crate::namespaces::NsFd::new(crate::namespaces::HeldNs::Net(initial));
        let entry = crate::fd::FdEntry {
            ops,
            offset: 0,
            flags: 0,
            status_flags: 0,
        };
        let initial = crate::fd::install(FAKE_TASK, entry).ok_or("install the namespace file")?;
        expect(
            sys(Syscall::Unshare, a0(CLONE_NEWNET)) == Some(0),
            "unshare(CLONE_NEWNET)",
        )?;
        let (route, pid) = open_route()?;
        for (net, errno, what) in [
            ((IFLA_NET_NS_FD, 9999), -9, "no file not -EBADF"),
            ((IFLA_NET_NS_FD, route as u32), -22, "a socket not -EINVAL"),
            (
                (IFLA_NET_NS_PID, i32::MAX as u32),
                -3,
                "no process not -ESRCH",
            ),
        ] {
            expect(new_dummy(route, pid, 40, net)? == errno, what)?;
        }
        expect(ns_of_dev().is_none(), "a refused request made a device")?;
        expect(
            new_dummy(route, pid, 41, (IFLA_NET_NS_FD, initial))? == 0 && ns_of_dev() == Some(0),
            "the device is not in the namespace of the file",
        )?;
        drop(Dummy);
        expect(
            new_dummy(route, pid, 42, (IFLA_NET_NS_PID, pid))? == 0
                && ns_of_dev().is_some_and(|ns| ns != 0),
            "the device is not in the namespace of the process",
        )?;
        drop(Dummy);

        // Another process, of the initial namespace, before and after its exit.
        const CHILD: u64 = 0xA7_3C1;
        struct Child;
        impl Drop for Child {
            fn drop(&mut self) {
                crate::task::mark_zombie(CHILD);
                crate::handlers::release_reaped_task(CHILD);
            }
        }
        let _ = crate::task::Task::new_registered(CHILD, CHILD);
        crate::handlers::register_task_to_pid(CHILD, CHILD);
        crate::handlers::register_pid_task_mapping(CHILD, CHILD);
        let child = Child;
        let net_file =
            || crate::handlers::namespace_fd_for_task(CHILD, crate::namespaces::NsFlavour::Net);
        expect(
            new_dummy(route, pid, 44, (IFLA_NET_NS_PID, CHILD as u32))? == 0
                && ns_of_dev() == Some(0)
                && net_file().is_some(),
            "a process that shares the initial namespace not found there",
        )?;
        drop(Dummy);
        crate::task::mark_zombie(CHILD);
        expect(
            new_dummy(route, pid, 45, (IFLA_NET_NS_PID, CHILD as u32))? == -3
                && ns_of_dev().is_none()
                && net_file().is_none(),
            "a process that has exited still names a network namespace",
        )?;
        drop(child);
        close(route);

        // A namespace of the initial user namespace, named from another one.
        expect(
            sys(Syscall::Unshare, a0(CLONE_NEWUSER | CLONE_NEWNET)) == Some(0),
            "unshare(CLONE_NEWUSER | CLONE_NEWNET)",
        )?;
        let (route, pid) = open_route()?;
        expect(
            new_dummy(route, pid, 43, (IFLA_NET_NS_FD, initial))? == -1 && ns_of_dev().is_none(),
            "a namespace of another user namespace not -EPERM",
        )?;
        close(route);
        close(u64::from(initial));
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/netns-lo",
    smoke_abi_netns_new_device_in_a_named_namespace
);
