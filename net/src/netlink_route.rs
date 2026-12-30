// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! `NETLINK_ROUTE` (rtnetlink) dump responder.
//!
//! systemd-udevd and systemd-networkd (plus `ip link` / `ip addr`) open a
//! `socket(AF_NETLINK, SOCK_RAW, NETLINK_ROUTE)` and send `RTM_GETLINK` /
//! `RTM_GETADDR` / `RTM_GETROUTE` dump requests to enumerate the machine's
//! interfaces, addresses, and IPv4 routes. This module parses those request
//! headers and builds the reply message stream describing NARF's interfaces:
//! a synthetic loopback (`lo`, ifindex 1) plus every NIC in the `iface`
//! registry.
//!
//! Wire layout follows `include/uapi/linux/{netlink,rtnetlink,if_link,
//! if_addr}.h`. Every message is `NLMSG_ALIGN`-padded and carries the
//! request's `seq` echoed back and kernel sender port ID (`pid = 0`), so the
//! requester's libnl / sd-netlink sequence and sender validation match Linux.
//! A dump terminates with an `NLMSG_DONE`; an unsupported request type answers
//! `NLMSG_ERROR(-EOPNOTSUPP)`.
//!
//! This is a DUMP responder only — it does not implement rtnetlink writes or
//! neighbor tables. Those degrade to `NLMSG_ERROR` so a caller sees a clean
//! errno rather than a hang.

extern crate alloc;

use alloc::vec;
use alloc::vec::Vec;

use crate::iface::flags::LinkFlags;
use crate::netlink_dump::NoSocket;
use crate::route::metrics::{Metric, Metrics};

// ── netlink message header (struct nlmsghdr) ────────────────────────────

/// `struct nlmsghdr` is 16 bytes: len(u32) type(u16) flags(u16) seq(u32)
/// pid(u32), all native (little-endian on x86_64).
pub const NLMSG_HDRLEN: usize = 16;

/// `NLMSG_ALIGNTO` — netlink aligns every message + attribute to 4 bytes.
pub const NLMSG_ALIGNTO: usize = 4;

/// Round `len` up to the next `NLMSG_ALIGNTO` boundary.
#[inline]
pub fn nlmsg_align(len: usize) -> usize {
    (len + NLMSG_ALIGNTO - 1) & !(NLMSG_ALIGNTO - 1)
}

/// Round `len` up to the next `RTA_ALIGNTO` boundary (same 4-byte grid).
#[inline]
pub fn rta_align(len: usize) -> usize {
    (len + NLMSG_ALIGNTO - 1) & !(NLMSG_ALIGNTO - 1)
}

// ── message types (nlmsg_type) ──────────────────────────────────────────

pub const NLMSG_NOOP: u16 = 1;
pub const NLMSG_ERROR: u16 = 2;
pub const NLMSG_DONE: u16 = 3;
/// Types below this are netlink control messages (`netlink_rcv_skb` skips them).
pub const NLMSG_MIN_TYPE: u16 = 0x10;

pub const RTM_NEWLINK: u16 = 16;
pub const RTM_DELLINK: u16 = 17;
pub const RTM_GETLINK: u16 = 18;
pub const RTM_SETLINK: u16 = 19;
pub const RTM_NEWADDR: u16 = 20;
pub const RTM_DELADDR: u16 = 21;
pub const RTM_GETADDR: u16 = 22;
pub const RTM_NEWROUTE: u16 = 24;
pub const RTM_DELROUTE: u16 = 25;
pub const RTM_GETROUTE: u16 = 26;
pub const RTM_NEWNEIGH: u16 = 28;
pub const RTM_DELNEIGH: u16 = 29;
pub const RTM_GETNEIGH: u16 = 30;
pub const RTM_NEWRULE: u16 = 32;
pub const RTM_DELRULE: u16 = 33;
pub const RTM_GETRULE: u16 = 34;
pub const RTM_NEWQDISC: u16 = 36;
pub const RTM_DELQDISC: u16 = 37;
pub const RTM_GETQDISC: u16 = 38;
pub const RTM_GETTCLASS: u16 = 42;
pub const RTM_GETTFILTER: u16 = 46;
pub const RTM_GETACTION: u16 = 50;
pub const RTM_GETADDRLABEL: u16 = 74;
const RTM_NEWMDB: u16 = 84;
const RTM_DELMDB: u16 = 85;
pub const RTM_GETMDB: u16 = 86;
pub const RTM_NEWNSID: u16 = 88;
pub const RTM_DELNSID: u16 = 89;
pub const RTM_GETNSID: u16 = 90;
pub const RTM_NEWNEXTHOP: u16 = 104;
pub const RTM_DELNEXTHOP: u16 = 105;
pub const RTM_GETNEXTHOP: u16 = 106;
pub const RTM_NEWNEXTHOPBUCKET: u16 = 116;
pub const RTM_GETNEXTHOPBUCKET: u16 = 118;
/// `RTM_MAX` (include/uapi/linux/rtnetlink.h): `rtnetlink_rcv_msg` rejects
/// larger types with -EOPNOTSUPP.
pub const RTM_MAX: u16 = 123;

// ── netlink flags (nlmsg_flags) ─────────────────────────────────────────

pub const NLM_F_REQUEST: u16 = 0x01;
pub const NLM_F_MULTI: u16 = 0x02;
pub const NLM_F_ACK: u16 = 0x04;
pub const NLM_F_ECHO: u16 = 0x08;
pub const NLM_F_CAPPED: u16 = 0x100;
pub const NLM_F_ACK_TLVS: u16 = 0x200;
pub const NLM_F_REPLACE: u16 = 0x100;
pub const NLM_F_EXCL: u16 = 0x200;
pub const NLM_F_CREATE: u16 = 0x400;
pub const NLM_F_APPEND: u16 = 0x800;
pub const NLM_F_ROOT: u16 = 0x100;
pub const NLM_F_MATCH: u16 = 0x200;
pub const NLM_F_DUMP: u16 = NLM_F_ROOT | NLM_F_MATCH;

// ── IFLA_* link attribute types (if_link.h) ─────────────────────────────

pub const IFLA_ADDRESS: u16 = 1;
pub const IFLA_BROADCAST: u16 = 2;
pub const IFLA_IFNAME: u16 = 3;
pub const IFLA_MTU: u16 = 4;
pub const IFLA_LINK: u16 = 5;
pub const IFLA_MASTER: u16 = 10;
pub const IFLA_PROTINFO: u16 = 12;
pub const IFLA_MAP: u16 = 14;
pub const IFLA_LINKINFO: u16 = 18;
pub const IFLA_QDISC: u16 = 6;
pub const IFLA_TXQLEN: u16 = 13;
pub const IFLA_OPERSTATE: u16 = 16;
pub const IFLA_LINKMODE: u16 = 17;
pub const IFLA_STATS64: u16 = 23;
/// `struct rtnl_link_stats`: the same in 32 bits each.
pub const IFLA_STATS: u16 = 7;
pub const IFLA_GROUP: u16 = 27;
const IFLA_PERM_ADDRESS: u16 = 54;
pub const IFLA_AF_SPEC: u16 = 26;
/// In `IFLA_EXT_MASK`: a link message is to be without statistics.
const RTEXT_FILTER_SKIP_STATS: u32 = 1 << 3;
/// A link message has the names of the device and nothing else.
const RTEXT_FILTER_NAME_ONLY: u32 = 1 << 8;
pub const IFLA_CARRIER: u16 = 33;
pub const IFLA_IFALIAS: u16 = 20;
const IFLA_PROTO_DOWN: u16 = 39;
/// `IFLA_XDP` and its nested `IFLA_XDP_*`.
pub const IFLA_XDP: u16 = 43;
pub const IFLA_XDP_FD: u16 = 1;
pub const IFLA_XDP_ATTACHED: u16 = 2;
pub const IFLA_XDP_FLAGS: u16 = 3;
pub const IFLA_XDP_PROG_ID: u16 = 4;
pub const IFLA_XDP_DRV_PROG_ID: u16 = 5;
pub const IFLA_XDP_SKB_PROG_ID: u16 = 6;
pub const IFLA_XDP_HW_PROG_ID: u16 = 7;
pub const IFLA_XDP_EXPECTED_FD: u16 = 8;
/// `IFLA_EVENT`: the `IFLA_EVENT_*` a notification reports.
pub const IFLA_EVENT: u16 = 44;
const IFLA_NEW_NETNSID: u16 = 45;
const IFLA_NEW_IFINDEX: u16 = 49;
pub const IF_OPER_UP: u8 = 6;
pub const IF_OPER_DOWN: u8 = 2;

// ── IFA_* address attribute types (if_addr.h) ───────────────────────────

pub const IFA_ADDRESS: u16 = 1;
pub const IFA_LOCAL: u16 = 2;
pub const IFA_LABEL: u16 = 3;
pub const IFA_CACHEINFO: u16 = 6;
pub const IFA_PROTO: u16 = 11;
pub const IFA_FLAGS: u16 = 8;
pub const IFA_RT_PRIORITY: u16 = 9;

// ── IFA_F_* address flags (if_addr.h) ───────────────────────────────────

pub const IFA_F_TEMPORARY: u32 = 0x01;
pub const IFA_F_DEPRECATED: u32 = 0x20;
pub const IFA_F_TENTATIVE: u32 = 0x40;
pub const IFA_F_PERMANENT: u32 = 0x80;
/// Another address of the device is the primary one of its prefix.
pub const IFA_F_SECONDARY: u32 = 0x01;
/// `INFINITY_LIFE_TIME` (`include/net/addrconf.h`).
const INFINITY_LIFE_TIME: u32 = 0xFFFF_FFFF;

// ── RTA_* route attribute types (rtnetlink.h) ──────────────────────────

pub const RTA_DST: u16 = 1;
pub const RTA_SRC: u16 = 2;
const RTA_IIF: u16 = 3;
pub const RTA_OIF: u16 = 4;
pub const RTA_GATEWAY: u16 = 5;
pub const RTA_PRIORITY: u16 = 6;
pub const RTA_PREFSRC: u16 = 7;
pub(crate) const RTA_METRICS: u16 = 8;
pub const RTA_TABLE: u16 = 15;

pub const NDA_DST: u16 = 1;
pub const NDA_LLADDR: u16 = 2;

pub const FRA_PRIORITY: u16 = 6;
pub const FRA_FWMARK: u16 = 10;
pub const FRA_FWMASK: u16 = 16;
pub const FRA_TABLE: u16 = 15;

pub const TCA_KIND: u16 = 1;
pub const TCA_OPTIONS: u16 = 2;
pub const TC_H_ROOT: u32 = 0xFFFF_FFFF;

pub const TCA_TAPRIO_ATTR_PRIOMAP: u16 = 1;
pub const TCA_TAPRIO_ATTR_SCHED_ENTRY_LIST: u16 = 2;
pub const TCA_TAPRIO_ATTR_SCHED_BASE_TIME: u16 = 3;
pub const TCA_TAPRIO_ATTR_SCHED_CLOCKID: u16 = 5;
pub const TCA_TAPRIO_ATTR_SCHED_CYCLE_TIME: u16 = 8;
pub const TCA_TAPRIO_ATTR_SCHED_CYCLE_TIME_EXTENSION: u16 = 9;
pub const TCA_TAPRIO_ATTR_FLAGS: u16 = 10;
pub const TCA_TAPRIO_ATTR_TXTIME_DELAY: u16 = 11;
pub const TCA_TAPRIO_ATTR_TC_ENTRY: u16 = 12;

pub const TCA_TAPRIO_SCHED_ENTRY: u16 = 1;
pub const TCA_TAPRIO_SCHED_ENTRY_INDEX: u16 = 1;
pub const TCA_TAPRIO_SCHED_ENTRY_CMD: u16 = 2;
pub const TCA_TAPRIO_SCHED_ENTRY_GATE_MASK: u16 = 3;
pub const TCA_TAPRIO_SCHED_ENTRY_INTERVAL: u16 = 4;

pub const TCA_TAPRIO_TC_ENTRY_INDEX: u16 = 1;
pub const TCA_TAPRIO_TC_ENTRY_MAX_SDU: u16 = 2;
pub const TCA_TAPRIO_TC_ENTRY_FP: u16 = 3;
pub const TCA_MQPRIO_MODE: u16 = 1;
pub const TCA_MQPRIO_SHAPER: u16 = 2;
pub const TCA_MQPRIO_MIN_RATE64: u16 = 3;
pub const TCA_MQPRIO_MAX_RATE64: u16 = 4;
pub const TCA_MQPRIO_TC_ENTRY: u16 = 5;
pub const TCA_MQPRIO_TC_ENTRY_INDEX: u16 = 1;
pub const TCA_MQPRIO_TC_ENTRY_FP: u16 = 2;
pub const TC_FP_EXPRESS: u32 = 1;
pub const TC_FP_PREEMPTIBLE: u32 = 2;

pub const TCA_TAPRIO_ATTR_FLAG_TXTIME_ASSIST: u32 = 1 << 0;
pub const TCA_TAPRIO_ATTR_FLAG_FULL_OFFLOAD: u32 = 1 << 1;

pub const TCA_CBS_PARMS: u16 = 1;
pub const TCA_ETF_PARMS: u16 = 1;
pub const TC_ETF_DEADLINE_MODE_ON: u32 = 1 << 0;
pub const TC_ETF_OFFLOAD_ON: u32 = 1 << 1;
pub const TC_ETF_SKIP_SOCK_CHECK: u32 = 1 << 2;

// ── interface flags (net_device_flags, if.h) ────────────────────────────

pub const IFF_UP: u32 = 0x1;
pub const IFF_BROADCAST: u32 = 0x2;
pub const IFF_LOOPBACK: u32 = 0x8;
pub const IFF_RUNNING: u32 = 0x40;
pub const IFF_MULTICAST: u32 = 0x1000;
pub const IFF_NOARP: u32 = 0x80;
/// Driver signals L1 up (carrier). `dev_get_flags` reports it for a running
/// device with carrier; NetworkManager reads carrier from it.
pub const IFF_LOWER_UP: u32 = 0x1_0000;

// ── ARP hardware types (ARPHRD_*, if_arp.h) ─────────────────────────────

pub const ARPHRD_ETHER: u16 = 1;
pub const ARPHRD_LOOPBACK: u16 = 772;

// ── address family (AF_INET) ────────────────────────────────────────────

pub const AF_INET: u8 = 2;
pub const AF_INET6: u8 = 10;

pub const RTPROT_KERNEL: u8 = 2;
pub const RTN_UNICAST: u8 = 1;
pub const RTN_LOCAL: u8 = 2;
pub const RTN_ANYCAST: u8 = 4;
pub const RTN_MULTICAST: u8 = 5;
pub const RTN_BLACKHOLE: u8 = 6;
pub const RTN_UNREACHABLE: u8 = 7;
pub const RTN_PROHIBIT: u8 = 8;
pub const RTN_THROW: u8 = 9;
pub const NUD_INCOMPLETE: u16 = 0x01;
pub const NUD_REACHABLE: u16 = 0x02;
pub const NUD_STALE: u16 = 0x04;
pub const NUD_DELAY: u16 = 0x08;
pub const NUD_PROBE: u16 = 0x10;
pub const NUD_FAILED: u16 = 0x20;
pub const NUD_NOARP: u16 = 0x40;
pub const NUD_PERMANENT: u16 = 0x80;
pub const NTF_ROUTER: u8 = 0x80;
pub const FR_ACT_TO_TBL: u8 = 1;

/// `-EOPNOTSUPP` — the errno an unsupported dump request answers with,
/// carried in the `NLMSG_ERROR` payload (negated, per netlink convention).
pub const EOPNOTSUPP: i32 = 95;
pub const EPERM: i32 = 1;
pub const ENOENT: i32 = 2;
/// `addrconf_add_dev`: IPv6 is disabled on the device.
pub const EACCES: i32 = 13;
pub const EEXIST: i32 = 17;
pub const ENODEV: i32 = 19;
pub const EINVAL: i32 = 22;
pub const ENETUNREACH: i32 = 101;
/// `fib_table_delete` / `ip6_route_del`: deleting a route that is not in
/// the FIB answers `-ESRCH` ("No such process"), not `-ENOENT`.
pub const ESRCH: i32 = 3;
/// `inet_rtm_deladdr` / `inet6_addr_del`: no such address on the device;
/// also `eth_prepare_mac_addr_change` for a multicast / all-zero MAC.
pub const EADDRNOTAVAIL: i32 = 99;
/// `neigh_add` / `neigh_delete`: `neigh_find_table()` has no table for the
/// requested `ndm_family`.
pub const EAFNOSUPPORT: i32 = 97;
pub const NLMSGERR_ATTR_MSG: u16 = 1;

// ── parsed request header ───────────────────────────────────────────────

/// The fields of an inbound `nlmsghdr` the dump responder cares about.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct NlMsgHdr {
    pub len: u32,
    pub msg_type: u16,
    pub flags: u16,
    pub seq: u32,
    pub pid: u32,
}

/// Parse the leading `struct nlmsghdr` out of a request buffer. Returns
/// `None` if the buffer is shorter than a header.
pub fn parse_hdr(buf: &[u8]) -> Option<NlMsgHdr> {
    if buf.len() < NLMSG_HDRLEN {
        return None;
    }
    Some(NlMsgHdr {
        len: u32::from_le_bytes([buf[0], buf[1], buf[2], buf[3]]),
        msg_type: u16::from_le_bytes([buf[4], buf[5]]),
        flags: u16::from_le_bytes([buf[6], buf[7]]),
        seq: u32::from_le_bytes([buf[8], buf[9], buf[10], buf[11]]),
        pid: u32::from_le_bytes([buf[12], buf[13], buf[14], buf[15]]),
    })
}

// ── message builders ────────────────────────────────────────────────────

/// How long the payload of one attribute is at most: its length counts the header too.
const RTATTR_MAX: usize = u16::MAX as usize - 4;

/// Append one `rtattr` (type + payload) to `body`, aligned to `RTA_ALIGNTO`.
/// `struct rtattr` is `rta_len(u16) rta_type(u16)` then payload; `rta_len`
/// counts the 4-byte header + payload (NOT the alignment padding).
pub(crate) fn push_rtattr(body: &mut Vec<u8>, rta_type: u16, payload: &[u8]) {
    let rta_len = (4 + payload.len()) as u16;
    body.extend_from_slice(&rta_len.to_le_bytes());
    body.extend_from_slice(&rta_type.to_le_bytes());
    body.extend_from_slice(payload);
    // Pad the attribute out to the next 4-byte boundary.
    let pad = rta_align(payload.len()) - payload.len();
    body.extend(core::iter::repeat_n(0u8, pad));
}

/// Frame `payload` as a complete netlink message: a 16-byte `nlmsghdr`
/// (len = header + payload, before trailing alignment) followed by the
/// payload, then trailing pad so the whole message is `NLMSG_ALIGN`-sized.
fn frame_message(msg_type: u16, flags: u16, seq: u32, pid: u32, payload: &[u8]) -> Vec<u8> {
    let len = (NLMSG_HDRLEN + payload.len()) as u32;
    let mut msg = Vec::with_capacity(nlmsg_align(len as usize));
    msg.extend_from_slice(&len.to_le_bytes());
    msg.extend_from_slice(&msg_type.to_le_bytes());
    msg.extend_from_slice(&flags.to_le_bytes());
    msg.extend_from_slice(&seq.to_le_bytes());
    msg.extend_from_slice(&pid.to_le_bytes());
    msg.extend_from_slice(payload);
    let pad = nlmsg_align(len as usize) - len as usize;
    msg.extend(core::iter::repeat_n(0u8, pad));
    msg
}

/// Description of one interface for the RTM_NEWLINK builder.
#[derive(Clone)]
struct LinkInfo {
    ifindex: u32,
    flags: u32,
    arphrd: u16,
    /// The kernel's own name of the device.
    name: alloc::string::String,
    /// The name that programs see (`dev->name`).
    ifname: alloc::sync::Arc<str>,
    /// Hardware address bytes (6 for ethernet; empty for loopback, which
    /// carries no IFLA_ADDRESS).
    mac: Vec<u8>,
    /// `dev->broadcast`, as long as `mac`.
    broadcast: Vec<u8>,
    mtu: u32,
    carrier: bool,
    tx_queue_len: u32,
    link_mode: u8,
    netdev_group: u32,
    stats: Option<crate::iface::IfaceCounterSnapshot>,
    /// The device's link kind (`dev->rtnl_link_ops->kind`), for the dump's
    /// kind filter.
    kind: Option<&'static str>,
    /// `dev->qdisc->ops->id` (`IFLA_QDISC`).
    qdisc: &'static str,
    /// `dev_net(dev)`, and the namespace that the message goes to.
    nets: (u64, u64),
}

fn link_stats64(stats: Option<&crate::iface::IfaceCounterSnapshot>) -> Vec<u8> {
    let values = match stats {
        Some(stats) => [
            stats.rx_packets,
            stats.tx_packets,
            stats.rx_bytes,
            stats.tx_bytes,
            stats.rx_errs,
            stats.tx_errs,
            stats.rx_drop,
            stats.tx_drop,
            stats.rx_multicast,
            stats.tx_colls,
            stats.rx_length_errors,
            stats.rx_over_errors,
            stats.rx_crc_errors,
            stats.rx_frame,
            stats.rx_fifo,
            stats.rx_missed_errors,
            stats.tx_aborted_errors,
            stats.tx_carrier,
            stats.tx_fifo,
            stats.tx_heartbeat_errors,
            stats.tx_window_errors,
            stats.rx_compressed,
            stats.tx_compressed,
            stats.rx_nohandler,
            stats.rx_otherhost_dropped,
        ],
        None => [0; 25],
    };
    let mut bytes = Vec::with_capacity(values.len() * core::mem::size_of::<u64>());
    for value in values {
        bytes.extend_from_slice(&value.to_ne_bytes());
    }
    bytes
}

/// `copy_rtnl_link_stats`: the lower half of each number of [`link_stats64`] but the last,
/// `rx_otherhost_dropped`, which `struct rtnl_link_stats` has not.
fn link_stats(stats64: &[u8]) -> Vec<u8> {
    const NUMBERS: usize = 24;
    let numbers = stats64.chunks_exact(8).take(NUMBERS);
    let halves = numbers.flat_map(|number| {
        let number = number.first_chunk().map_or(0, |n| u64::from_ne_bytes(*n));
        (number as u32).to_ne_bytes()
    });
    halves.collect()
}

/// The number of the master of the device `name` (`netdev_master_upper_dev_get`).
fn master_ifindex(name: &str) -> Option<u32> {
    let dev = crate::iface::uid_of(name)?;
    let master = crate::netdev_adj::netdev_master_upper_dev_get(dev)?;
    crate::iface::lookup_uid(master).map(|master| master.ifindex)
}

/// Build one `RTM_NEWLINK` message. Payload is `struct ifinfomsg` +
/// IFLA_IFNAME / IFLA_ADDRESS / IFLA_MTU attributes. `ifi_change` is 0, as in
/// every reply; a notification may name flags ([`link_notification`]).
/// `net_admin`: the reader is `capable(CAP_NET_ADMIN)`, see
/// [`link_ops::fill_link`]. `ext_mask` is `IFLA_EXT_MASK` of its request.
fn build_newlink(link: &LinkInfo, seq: u32, pid: u32, net_admin: bool, ext_mask: u32) -> Vec<u8> {
    // struct ifinfomsg: family(u8) pad(u8) type(u16) index(i32) flags(u32) change(u32)
    let mut body = Vec::new();
    body.push(0u8); // ifi_family = AF_UNSPEC
    body.push(0u8); // __ifi_pad
    body.extend_from_slice(&link.arphrd.to_le_bytes()); // ifi_type
    body.extend_from_slice(&(link.ifindex as i32).to_le_bytes()); // ifi_index

    // `dev_get_flags`: a running device with carrier also reports
    // IFF_LOWER_UP (NARF links that run have carrier).
    let flags = if link.flags & IFF_RUNNING != 0 {
        link.flags | IFF_LOWER_UP
    } else {
        link.flags
    };
    body.extend_from_slice(&flags.to_le_bytes()); // ifi_flags
    body.extend_from_slice(&0u32.to_le_bytes()); // ifi_change

    // IFLA_IFNAME is a NUL-terminated string.
    let mut name_bytes = link.ifname.as_bytes().to_vec();
    name_bytes.push(0);
    push_rtattr(&mut body, IFLA_IFNAME, &name_bytes);
    if ext_mask & RTEXT_FILTER_NAME_ONLY != 0 {
        return frame_message(RTM_NEWLINK, NLM_F_MULTI, seq, pid, &body);
    }
    if !link.mac.is_empty() {
        push_rtattr(&mut body, IFLA_ADDRESS, &link.mac);
        push_rtattr(&mut body, IFLA_BROADCAST, &link.broadcast);
    }
    push_rtattr(&mut body, IFLA_MTU, &link.mtu.to_le_bytes());
    let mut qdisc = Vec::from(link.qdisc.as_bytes());
    qdisc.push(0);
    push_rtattr(&mut body, IFLA_QDISC, &qdisc);
    push_rtattr(&mut body, IFLA_TXQLEN, &link.tx_queue_len.to_ne_bytes());
    let running = link.flags & IFF_UP != 0 && link.carrier;
    push_rtattr(
        &mut body,
        IFLA_OPERSTATE,
        &[if running { IF_OPER_UP } else { IF_OPER_DOWN }],
    );
    push_rtattr(&mut body, IFLA_LINKMODE, &[link.link_mode]);
    push_rtattr(&mut body, IFLA_GROUP, &link.netdev_group.to_ne_bytes());
    push_rtattr(&mut body, IFLA_CARRIER, &[u8::from(link.carrier)]);
    // `nla_put_ifalias`.
    if let Some(mut alias) = crate::iface::attrs::alias_of(link.nets.0, &link.name) {
        alias.push(0);
        push_rtattr(&mut body, IFLA_IFALIAS, &alias);
    }
    body.extend_from_slice(&link_limits::fill(link));
    if ext_mask & RTEXT_FILTER_SKIP_STATS == 0 {
        let stats = link_stats64(link.stats.as_ref());
        push_rtattr(&mut body, IFLA_STATS64, &stats);
        push_rtattr(&mut body, IFLA_STATS, &link_stats(&stats));
    }
    // `put_master_ifindex`: the master upper device (`netdev_master_upper_dev_get`).
    if let Some(master) = master_ifindex(&link.name) {
        push_rtattr(&mut body, IFLA_MASTER, &master.to_ne_bytes());
    }
    // `rtnl_fill_link_netnsid` + `rtnl_link_fill` for a device of a link
    // kind: IFLA_LINK_NETNSID, IFLA_LINK and IFLA_LINKINFO.
    let info = link_ops::fill_link(&link.name, link.ifindex, link.nets, net_admin);
    body.extend_from_slice(&info);
    // `dev->perm_addr`, for a device whose driver tells it.
    let permanent = crate::nic::with_control(&link.name, |nic| nic.permanent_mac()).ok();
    if let Some(mac) = permanent.filter(|mac| *mac != [0; 6]) {
        push_rtattr(&mut body, IFLA_PERM_ADDRESS, &mac);
    }
    push_rtattr(&mut body, IFLA_XDP, &rtnl_xdp_fill(&link.name));
    let af_spec = af_spec::fill(link, ext_mask);
    if !af_spec.is_empty() {
        push_rtattr(&mut body, IFLA_AF_SPEC, &af_spec);
    }

    frame_message(RTM_NEWLINK, NLM_F_MULTI, seq, pid, &body)
}

/// `rtnl_xdp_fill`: the per-mode program ids present (`rtnl_xdp_report_one`
/// for SKB, DRV, HW, in that order), `IFLA_XDP_ATTACHED`, and
/// `IFLA_XDP_PROG_ID` unless several modes hold programs.
pub(crate) fn rtnl_xdp_fill(iface: &str) -> Vec<u8> {
    let (mode, ids) = crate::bypass::classifier::rtnl_xdp_attached(iface);
    let mut nest = Vec::new();
    let mut prog_id = 0u32;
    for (id, attr) in [
        (ids[0], IFLA_XDP_SKB_PROG_ID),
        (ids[1], IFLA_XDP_DRV_PROG_ID),
        (ids[2], IFLA_XDP_HW_PROG_ID),
    ] {
        if id != 0 {
            prog_id = id;
            push_rtattr(&mut nest, attr, &id.to_ne_bytes());
        }
    }
    push_rtattr(&mut nest, IFLA_XDP_ATTACHED, &[mode]);
    if prog_id != 0 && mode != crate::bypass::classifier::XDP_ATTACHED_MULTI {
        push_rtattr(&mut nest, IFLA_XDP_PROG_ID, &prog_id.to_ne_bytes());
    }
    nest
}

/// `do_setlink`'s `IFLA_XDP` arm: `IFLA_XDP_ATTACHED` / `IFLA_XDP_PROG_ID`
/// are read-only (`-EINVAL`); `IFLA_XDP_FLAGS` must stay within
/// `XDP_FLAGS_MASK` with at most one mode bit (`-EINVAL`); with
/// `IFLA_XDP_FD`, `XDP_FLAGS_REPLACE` needs `IFLA_XDP_EXPECTED_FD`
/// (`-EINVAL`), and `dev_change_xdp_fd` attaches (fd ≥ 0) or detaches.
pub(crate) fn setlink_xdp(iface: &str, nest: &[u8]) -> Result<(), i32> {
    const ERANGE: i32 = 34;
    use crate::bypass::classifier::{XDP_FLAGS_MASK, XDP_FLAGS_MODES, XDP_FLAGS_REPLACE};
    let mut fd = None;
    let mut expected = None;
    let mut flags = 0u32;
    let mut read_only = false;
    let mut flags_attr = None;
    for_each_nla(nest, |kind, payload| {
        let word = || -> Result<[u8; 4], i32> {
            // ifla_xdp_policy (NLA_S32 / NLA_U32): shorter is -ERANGE.
            payload
                .get(..4)
                .and_then(|b| b.try_into().ok())
                .ok_or(ERANGE)
        };
        match kind {
            IFLA_XDP_FD => fd = Some(i32::from_ne_bytes(word()?)),
            IFLA_XDP_EXPECTED_FD => expected = Some(i32::from_ne_bytes(word()?)),
            IFLA_XDP_FLAGS => flags_attr = Some(u32::from_ne_bytes(word()?)),
            IFLA_XDP_ATTACHED => {
                if payload.is_empty() {
                    return Err(ERANGE);
                }
                read_only = true;
            }
            IFLA_XDP_PROG_ID => {
                word()?;
                read_only = true;
            }
            _ => {}
        }
        Ok(())
    })?;
    if read_only {
        return Err(EINVAL);
    }
    if let Some(f) = flags_attr {
        if f & !XDP_FLAGS_MASK != 0 || (f & XDP_FLAGS_MODES).count_ones() > 1 {
            return Err(EINVAL);
        }
        flags = f;
    }
    let Some(fd) = fd else {
        return Ok(());
    };
    let mut expected_fd = -1;
    if flags & XDP_FLAGS_REPLACE != 0 {
        expected_fd = expected.ok_or(EINVAL)?;
    }
    // dev_change_xdp_fd.
    let new = if fd >= 0 {
        Some(crate::bypass::xdp_dev::resolve_prog_fd(fd).map_err(|e| -e)?)
    } else {
        None
    };
    let old = if expected_fd >= 0 {
        Some(crate::bypass::xdp_dev::resolve_prog_fd(expected_fd).map_err(|e| -e)?)
    } else {
        None
    };
    crate::bypass::xdp_dev::dev_change_xdp_fd(iface, new, old, flags).map_err(|e| match e {
        crate::bypass::classifier::ClassifyError::Attach { errno, .. }
        | crate::bypass::classifier::ClassifyError::Device(errno) => errno.abs(),
        _ => EINVAL,
    })
}

fn clear_multipart(message: &mut [u8]) {
    if message.len() >= NLMSG_HDRLEN {
        let flags = u16::from_ne_bytes([message[6], message[7]]) & !NLM_F_MULTI;
        message[6..8].copy_from_slice(&flags.to_ne_bytes());
    }
}

/// `rtm_table`, and the same field of a rule, for table `id`: a number that does
/// not fit is only in the attribute (RT_TABLE_COMPAT).
fn table_byte(id: u32) -> u8 {
    u8::try_from(id).unwrap_or(252)
}

/// `ifa_address`: the other end of the link of `addr` on `iface`, or `addr`.
fn peer_of(iface: &str, addr: [u8; 4], prefix_len: u8) -> [u8; 4] {
    let addr = crate::ipv4::Ipv4Addr(addr);
    crate::ifaddr::peer_of(iface, crate::ifaddr::IfaceAddr { addr, prefix_len }).0
}

/// Description of one address for the RTM_NEWADDR builder.
struct AddrInfo {
    ifindex: u32,
    prefix_len: u8,
    /// IPv4 address in [a, b, c, d] order.
    addr: [u8; 4],
    /// `ifa_address`: the other end of the link, or the address.
    peer: [u8; 4],
    /// `IFA_F_SECONDARY`.
    secondary: bool,
    /// The other flags that it was given ([`crate::ifaddr::kept_flags`]).
    given: u32,
    label: alloc::string::String,
}

impl AddrInfo {
    fn flags(&self) -> u32 {
        let secondary = if self.secondary { IFA_F_SECONDARY } else { 0 };
        self.given | IFA_F_PERMANENT | secondary
    }
}

/// Build one `RTM_NEWADDR` message. Payload is `struct ifaddrmsg` +
/// IFA_ADDRESS / IFA_LOCAL / IFA_LABEL attributes.
fn build_newaddr(a: &AddrInfo, seq: u32, pid: u32) -> Vec<u8> {
    // struct ifaddrmsg: family(u8) prefixlen(u8) flags(u8) scope(u8) index(u32)
    let mut body = Vec::new();
    body.push(AF_INET); // ifa_family
    body.push(a.prefix_len); // ifa_prefixlen
                             // ifa_flags: the low byte of the IFA_FLAGS word below (static → PERMANENT).
    body.push(a.flags() as u8);
    // ifa_scope: 0 = RT_SCOPE_UNIVERSE for a routable addr, 254 =
    // RT_SCOPE_HOST for loopback (127.0.0.0/8).
    let scope = if a.addr[0] == 127 { 254u8 } else { 0u8 };
    body.push(scope);
    body.extend_from_slice(&a.ifindex.to_ne_bytes()); // ifa_index

    push_rtattr(&mut body, IFA_ADDRESS, &a.peer);
    push_rtattr(&mut body, IFA_LOCAL, &a.addr);
    let mut label_bytes = a.label.as_bytes().to_vec();
    label_bytes.push(0);
    push_rtattr(&mut body, IFA_LABEL, &label_bytes);
    // `inet_fill_ifaddr` always emits the full 32-bit flags word and the
    // lifetimes. NARF's IPv4 addresses are configured statically (no
    // lifetime), which Linux reports as IFA_F_PERMANENT with infinite
    // preferred/valid lifetimes (`set_ifa_lifetime`). systemd-resolved's
    // `link_address_update_rtnl` fails the whole manager with ENODATA when
    // IFA_FLAGS is missing.
    push_rtattr(&mut body, IFA_FLAGS, &a.flags().to_ne_bytes());
    push_rtattr(
        &mut body,
        IFA_CACHEINFO,
        &ifa_cacheinfo(INFINITY_LIFE_TIME, INFINITY_LIFE_TIME),
    );

    frame_message(RTM_NEWADDR, NLM_F_MULTI, seq, pid, &body)
}

/// `struct ifa_cacheinfo { ifa_prefered, ifa_valid, cstamp, tstamp }`
/// (`put_cacheinfo`). The two timestamps are hundredths of a second since
/// boot at creation / last update, which are 0 here.
// LINUX-GAP: NARF does not record the two for an IPv4 address.
fn ifa_cacheinfo(preferred: u32, valid: u32) -> [u8; 16] {
    let mut ci = [0u8; 16];
    ci[0..4].copy_from_slice(&preferred.to_ne_bytes());
    ci[4..8].copy_from_slice(&valid.to_ne_bytes());
    ci
}

/// Remaining lifetime in whole seconds for a monotonic-ns deadline, the way
/// `inet6_fill_ifaddr` ages `prefered_lft` / `valid_lft`.
fn remaining_lifetime(deadline_ns: u64, now_ns: u64) -> u32 {
    if deadline_ns >= crate::ipv6::addrs::FOREVER_NS {
        return INFINITY_LIFE_TIME;
    }
    let secs = deadline_ns.saturating_sub(now_ns) / 1_000_000_000;
    secs.min(u64::from(INFINITY_LIFE_TIME - 1)) as u32
}

/// `inet6_fill_ifaddr` for an address that has nothing but what `addr` says.
fn build_newaddr_v6(
    addr: &crate::ipv6::addrs::Ipv6IfAddr,
    ifindex: u32,
    seq: u32,
    pid: u32,
) -> Vec<u8> {
    build_ifaddr6(&addr.clone().into(), ifindex, seq, pid)
}

/// `inet6_fill_ifaddr`.
fn build_ifaddr6(ifa: &crate::ipv6::addrs::Ifa, ifindex: u32, seq: u32, pid: u32) -> Vec<u8> {
    let addr = &ifa.addr;
    let mut body = Vec::new();
    body.push(AF_INET6);
    body.push(addr.prefix_len);
    let flags = ifa.flags;
    // `put_ifaddrmsg`: the legacy u8 field carries the low byte.
    body.push(flags as u8);
    // `put_ifaddrmsg(..., rt_scope(ifa->scope), ...)`: an RT_SCOPE_* value
    // (RT_SCOPE_LINK for fe80::/10), not the IPV6_ADDR_* scope bits.
    body.push(crate::ipv6::addrs::rt_scope(
        crate::ipv6::addrs::ipv6_addr_scope(&addr.addr),
    ));
    body.extend_from_slice(&ifindex.to_ne_bytes());
    if let Some(peer) = &ifa.peer {
        push_rtattr(&mut body, IFA_LOCAL, &addr.addr);
        push_rtattr(&mut body, IFA_ADDRESS, peer);
    } else {
        push_rtattr(&mut body, IFA_ADDRESS, &addr.addr);
    }
    if ifa.rt_priority != 0 {
        push_rtattr(&mut body, IFA_RT_PRIORITY, &ifa.rt_priority.to_ne_bytes());
    }
    let now = narf_scheduler::narf_time::monotonic_ns();
    let preferred = remaining_lifetime(addr.preferred_deadline_ns, now);
    let valid = remaining_lifetime(addr.valid_deadline_ns, now);
    let mut times = ifa_cacheinfo(preferred, valid);
    // `cstamp_delta`.
    let hundredths = |ns: u64| ((ns / 10_000_000) as u32).to_ne_bytes();
    times[8..12].copy_from_slice(&hundredths(ifa.cstamp_ns));
    times[12..].copy_from_slice(&hundredths(ifa.tstamp_ns));
    push_rtattr(&mut body, IFA_CACHEINFO, &times);
    push_rtattr(&mut body, IFA_FLAGS, &flags.to_ne_bytes());
    if ifa.proto != 0 {
        push_rtattr(&mut body, IFA_PROTO, &[ifa.proto]);
    }
    frame_message(RTM_NEWADDR, NLM_F_MULTI, seq, pid, &body)
}

/// Build one `RTM_NEWROUTE` message from the kernel FIB. Payload is
/// `struct rtmsg` followed by the Linux route attributes relevant to IPv4
/// consumers (`RTA_DST`, `RTA_OIF`, gateway, metric, and preferred source).
/// `ifindex` is 0 for a route that refuses its packets. Several next hops are in
/// RTA_MULTIPATH.
fn build_newroute(alias: &crate::route::FibAlias, ifindex: u32, seq: u32, pid: u32) -> Vec<u8> {
    let route = &alias.route;
    let mut body = vec![
        AF_INET,                 // rtm_family
        route.dst.prefix_len,    // rtm_dst_len
        0,                       // rtm_src_len
        alias.tos,               // rtm_tos
        table_byte(route.table), // rtm_table
        route.protocol,          // rtm_protocol, as installed
        route.scope as u8,       // rtm_scope
        alias.kind,              // rtm_type
    ];

    // `fib_nexthop_info`: rtm_flags. Those of several next hops are with them.
    const RTNH_F_DEAD: u32 = 1;
    const RTNH_F_ONLINK: u32 = 4;
    const RTNH_F_LINKDOWN: u32 = 16;
    let mut rtm_flags = 0;
    let single = alias.hops.is_empty() && alias.nh.is_none();
    if single && alias.unusable() {
        rtm_flags |= RTNH_F_DEAD;
    }
    if single && alias.linkdown {
        rtm_flags |= RTNH_F_LINKDOWN;
    }
    if single && alias.onlink {
        rtm_flags |= RTNH_F_ONLINK;
    }
    body.extend_from_slice(&rtm_flags.to_ne_bytes());

    // Linux omits RTA_DST for the default route (/0).
    if route.dst.prefix_len != 0 {
        push_rtattr(&mut body, RTA_DST, &route.dst.addr.0);
    }
    if let Some(nh) = &alias.nh {
        via_nexthop::push(&mut body, nh);
    } else if !alias.hops.is_empty() {
        multipath::push4(&mut body, &alias.hops);
    } else {
        if ifindex != 0 {
            push_rtattr(&mut body, RTA_OIF, &ifindex.to_le_bytes());
        }
        if let Some(gateway) = route.gateway {
            next_hop::push_gateway4(&mut body, gateway);
        }
    }
    if route.metric != 0 {
        push_rtattr(&mut body, RTA_PRIORITY, &route.metric.to_le_bytes());
    }
    alias.metrics.get().push(&mut body);
    if let Some(src) = route.src_hint {
        push_rtattr(&mut body, RTA_PREFSRC, &src.0);
    }
    push_rtattr(&mut body, RTA_TABLE, &route.table.to_ne_bytes());

    frame_message(RTM_NEWROUTE, NLM_F_MULTI, seq, pid, &body)
}

/// What [`build_route_v6`] shows.
struct Node6<'a> {
    table: u32,
    /// `rtm_type`.
    kind: u8,
    rtm_flags: u32,
    /// RTA_METRICS, the MTU in it `mtu` if that is given.
    metrics: Metrics,
    mtu: Option<u32>,
    /// `fib6_prefsrc`.
    prefsrc: Option<[u8; 16]>,
    /// One route, or those that share its packets.
    hops: &'a [Hop6<'a>],
    /// The object that the one route leads through.
    nh: Option<&'a crate::nexthop::Nexthop>,
    /// The packets that it is shown for; `None` shows the route itself.
    packets: Option<getroute6::Packets>,
}

/// One next hop of a [`Node6`].
struct Hop6<'a> {
    route: &'a crate::ipv6::route::Route,
    ifindex: u32,
    weight: u16,
    /// RTNH_F_DEAD, RTNH_F_LINKDOWN.
    flags: u8,
}

/// `rt6_fill_node`. Several next hops are in RTA_MULTIPATH.
fn build_route_v6(node: &Node6<'_>, seq: u32, pid: u32) -> Vec<u8> {
    let &Node6 {
        table,
        kind,
        rtm_flags,
        mut metrics,
        mtu,
        prefsrc,
        hops,
        nh,
        packets,
    } = node;
    let (route, ifindex) = (hops[0].route, hops[0].ifindex);
    let mut body = Vec::new();
    body.push(AF_INET6);
    let (dst_len, src_len) = packets.map_or((route.prefix_len, 0), |_| (128, 128));
    body.extend_from_slice(&[dst_len, src_len, 0]);
    body.push(table_byte(table));
    body.push(route.protocol); // `rtm_protocol = rt->fib6_protocol`
    body.push(0);
    body.push(kind);
    // Those of several next hops are with them.
    let own_flags = if hops.len() == 1 { hops[0].flags } else { 0 };
    body.extend_from_slice(&(rtm_flags | u32::from(own_flags)).to_ne_bytes());
    if let Some(packets) = &packets {
        push_rtattr(&mut body, RTA_DST, &packets.dst);
        push_rtattr(&mut body, RTA_SRC, &packets.src);
        if packets.iif != 0 {
            push_rtattr(&mut body, RTA_IIF, &packets.iif.to_ne_bytes());
        }
        if let Some(prefsrc) = &packets.prefsrc {
            push_rtattr(&mut body, RTA_PREFSRC, prefsrc);
        }
    } else if route.prefix_len != 0 {
        push_rtattr(&mut body, RTA_DST, &route.prefix);
    }
    if let Some(prefsrc) = &prefsrc {
        push_rtattr(&mut body, RTA_PREFSRC, prefsrc);
    }
    if let Some(mtu) = mtu {
        metrics.set(Metric::Mtu, mtu);
    }
    metrics.push(&mut body);
    if let Some(nh) = nh {
        via_nexthop::push(&mut body, nh);
    } else if hops.len() == 1 {
        if ifindex != 0 {
            push_rtattr(&mut body, RTA_OIF, &ifindex.to_ne_bytes());
        }
        if let Some(gateway) = route.gateway {
            push_rtattr(&mut body, RTA_GATEWAY, &gateway);
        }
    } else {
        let shown = hops.iter().map(|hop| multipath::Shown {
            flags: hop.flags,
            weight: hop.weight,
            ifindex: hop.ifindex,
            gateway: hop.route.gateway.as_ref().map(|gateway| &gateway[..]),
            via: None,
        });
        multipath::push(&mut body, shown);
    }
    push_rtattr(&mut body, RTA_PRIORITY, &route.metric.to_ne_bytes());
    push_rtattr(&mut body, RTA_TABLE, &table.to_ne_bytes());
    // `rtnl_put_cacheinfo`: an RTF_EXPIRES route's remaining lifetime in
    // clock_t (USER_HZ = 100); then RTA_PREF on every route.
    const RTA_CACHEINFO: u16 = 12;
    const RTA_PREF: u16 = 20;
    let expires = if route.valid_deadline_ns == 0 || route.valid_deadline_ns == u64::MAX {
        0
    } else {
        let now = narf_scheduler::narf_time::monotonic_ns();
        (route.valid_deadline_ns.saturating_sub(now) / 10_000_000).min(i32::MAX as u64) as u32
    };
    let mut cacheinfo = [0u8; 32];
    cacheinfo[8..12].copy_from_slice(&expires.to_ne_bytes());
    push_rtattr(&mut body, RTA_CACHEINFO, &cacheinfo);
    push_rtattr(&mut body, RTA_PREF, &[route.pref]);
    frame_message(RTM_NEWROUTE, NLM_F_MULTI, seq, pid, &body)
}

struct NeighInfo<'a> {
    family: u8,
    dst: &'a [u8],
    mac: Option<[u8; 6]>,
    ifindex: u32,
    state: u16,
    flags: u8,
    usage: neigh_event::Usage,
}

fn build_newneigh(neigh: &NeighInfo<'_>, seq: u32, pid: u32) -> Vec<u8> {
    let mut body = Vec::new();
    body.push(neigh.family);
    body.push(0);
    body.extend_from_slice(&0u16.to_ne_bytes());
    body.extend_from_slice(&(neigh.ifindex as i32).to_ne_bytes());
    body.extend_from_slice(&neigh.state.to_ne_bytes());
    body.push(neigh.flags);
    body.push(0);
    push_rtattr(&mut body, NDA_DST, neigh.dst);
    if let Some(mac) = neigh.mac {
        push_rtattr(&mut body, NDA_LLADDR, &mac);
    }
    neigh.usage.push(&mut body);
    frame_message(RTM_NEWNEIGH, NLM_F_MULTI, seq, pid, &body)
}

/// `neigh_app_ns`: the programs that enter neighbours are asked for the address of the
/// neighbour `ip`, an address of either family, on `iface`.
pub(crate) fn ask_programs(net_ns_id: u64, iface: &str, ip: &[u8]) {
    let Some(ifindex) = ifindex_for_name_in(net_ns_id, iface) else {
        return;
    };
    // `struct ndmsg`.
    let family = if ip.len() == 4 { AF_INET } else { AF_INET6 };
    let mut body = alloc::vec![family, 0, 0, 0];
    body.extend_from_slice(&ifindex.to_ne_bytes());
    body.extend_from_slice(&NUD_INCOMPLETE.to_ne_bytes());
    body.extend_from_slice(&[0, 0]);
    push_rtattr(&mut body, NDA_DST, ip);
    let message = frame_message(RTM_GETNEIGH, NLM_F_REQUEST, 0, 0, &body);
    // `RTNLGRP_NEIGH`.
    multicast(net_ns_id, 1 << (3 - 1), &message);
}

fn build_qdisc_msg(
    ifindex: u32,
    handle: u32,
    parent: u32,
    kind: &[u8],
    options: Option<&[u8]>,
    seq: u32,
    pid: u32,
) -> Vec<u8> {
    // struct tcmsg: family(u8), pad1(u8), pad2(u16), ifindex(i32),
    // handle(u32), parent(u32), info(u32).
    let mut body = Vec::new();
    body.push(0);
    body.push(0);
    body.extend_from_slice(&0u16.to_ne_bytes());
    body.extend_from_slice(&(ifindex as i32).to_ne_bytes());
    body.extend_from_slice(&handle.to_ne_bytes());
    body.extend_from_slice(&parent.to_ne_bytes());
    body.extend_from_slice(&0u32.to_ne_bytes());
    push_rtattr(&mut body, TCA_KIND, kind);
    if let Some(opts) = options {
        push_rtattr(&mut body, TCA_OPTIONS | 0x8000, opts);
    }
    frame_message(RTM_NEWQDISC, NLM_F_MULTI, seq, pid, &body)
}

fn build_newqdisc(ifindex: u32, seq: u32, pid: u32) -> Vec<u8> {
    build_qdisc_msg(ifindex, 0, TC_H_ROOT, b"noqueue\0", None, seq, pid)
}

/// `mqprio_dump`: `TCA_OPTIONS` is the `struct tc_mqprio_qopt` followed by
/// MODE / SHAPER (when set), the MIN/MAX_RATE64 nests (when set) and the
/// 16 TC entries.
fn mqprio_options(m: &crate::nic::Mqprio) -> Vec<u8> {
    use crate::nic::{
        TC_MQPRIO_F_MAX_RATE, TC_MQPRIO_F_MIN_RATE, TC_MQPRIO_F_MODE, TC_MQPRIO_F_SHAPER,
    };
    let mut opts = alloc::vec![0u8; 84];
    opts[0] = m.num_tc;
    opts[1..17].copy_from_slice(&m.prio_tc_map);
    opts[17] = m.hw;
    for tc in 0..16 {
        opts[18 + tc * 2..20 + tc * 2].copy_from_slice(&m.count[tc].to_ne_bytes());
        opts[50 + tc * 2..52 + tc * 2].copy_from_slice(&m.offset[tc].to_ne_bytes());
    }
    if m.flags & TC_MQPRIO_F_MODE != 0 {
        push_rtattr(&mut opts, TCA_MQPRIO_MODE, &m.mode.to_ne_bytes());
    }
    if m.flags & TC_MQPRIO_F_SHAPER != 0 {
        push_rtattr(&mut opts, TCA_MQPRIO_SHAPER, &m.shaper.to_ne_bytes());
    }
    for (flag, kind, rates) in [
        (TC_MQPRIO_F_MIN_RATE, TCA_MQPRIO_MIN_RATE64, &m.min_rate),
        (TC_MQPRIO_F_MAX_RATE, TCA_MQPRIO_MAX_RATE64, &m.max_rate),
    ] {
        if m.flags & flag != 0 {
            let mut nest = Vec::new();
            for rate in rates.iter().take(usize::from(m.num_tc)) {
                push_rtattr(&mut nest, kind, &rate.to_ne_bytes());
            }
            push_rtattr(&mut opts, kind, &nest);
        }
    }
    for tc in 0..16u32 {
        let mut entry = Vec::new();
        push_rtattr(&mut entry, TCA_MQPRIO_TC_ENTRY_INDEX, &tc.to_ne_bytes());
        let fp = if m.preemptible_tcs & (1 << tc) != 0 {
            TC_FP_PREEMPTIBLE
        } else {
            TC_FP_EXPRESS
        };
        push_rtattr(&mut entry, TCA_MQPRIO_TC_ENTRY_FP, &fp.to_ne_bytes());
        push_rtattr(&mut opts, TCA_MQPRIO_TC_ENTRY | 0x8000, &entry);
    }
    opts
}

/// A device without an offload qdisc: its software qdiscs when it has a
/// transmit-queue contract (`tc::dump_messages`), else `noqueue`.
fn software_or_noqueue(net_ns_id: u64, link: &LinkInfo, seq: u32, pid: u32) -> Vec<Vec<u8>> {
    tc::dump_messages(net_ns_id, link.ifindex, seq, pid)
        .unwrap_or_else(|| alloc::vec![build_newqdisc(link.ifindex, seq, pid)])
}

/// The classes of a device (`tc_dump_tclass`): an `mq` root's, one a
/// queue. Offload roots (mqprio/taprio) keep no class objects here.
fn build_tclass_messages(net_ns_id: u64, link: &LinkInfo, seq: u32, pid: u32) -> Vec<Vec<u8>> {
    tc::class_messages(net_ns_id, link.ifindex, seq, pid).unwrap_or_default()
}

fn build_qdisc_messages(net_ns_id: u64, link: &LinkInfo, seq: u32, pid: u32) -> Vec<Vec<u8>> {
    if let Some((m, handle)) = crate::iface::mqprio(&link.name) {
        return alloc::vec![build_qdisc_msg(
            link.ifindex,
            handle,
            TC_H_ROOT,
            b"mqprio\0",
            Some(&mqprio_options(&m)),
            seq,
            pid,
        )];
    }
    let Ok(sched) = crate::nic::with_control(&link.name, |nic| nic.traffic_schedule()) else {
        return software_or_noqueue(net_ns_id, link, seq, pid);
    };
    let active = !sched.gates.is_empty()
        || !sched.shapers.is_empty()
        || sched.launch_time_queues != 0
        || sched.preemptible_queues != 0;
    if !active {
        return software_or_noqueue(net_ns_id, link, seq, pid);
    }
    let mut out = Vec::new();
    if !sched.gates.is_empty() || sched.preemptible_queues != 0 || sched.base_time_ns != 0 {
        let mut opts = Vec::new();
        push_rtattr(
            &mut opts,
            TCA_TAPRIO_ATTR_SCHED_BASE_TIME,
            &(sched.base_time_ns as i64).to_ne_bytes(),
        );
        push_rtattr(
            &mut opts,
            TCA_TAPRIO_ATTR_SCHED_CYCLE_TIME,
            &(u64::from(sched.cycle_ns) as i64).to_ne_bytes(),
        );
        let flags = TCA_TAPRIO_ATTR_FLAG_FULL_OFFLOAD
            | if sched.launch_time_queues != 0 {
                TCA_TAPRIO_ATTR_FLAG_TXTIME_ASSIST
            } else {
                0
            };
        push_rtattr(&mut opts, TCA_TAPRIO_ATTR_FLAGS, &flags.to_ne_bytes());
        if !sched.gates.is_empty() {
            let mut entries = Vec::new();
            for (index, gate) in sched.gates.iter().enumerate() {
                let mut entry = Vec::new();
                push_rtattr(
                    &mut entry,
                    TCA_TAPRIO_SCHED_ENTRY_INDEX,
                    &(index as u32).to_ne_bytes(),
                );
                push_rtattr(&mut entry, TCA_TAPRIO_SCHED_ENTRY_CMD, &[0u8]);
                push_rtattr(
                    &mut entry,
                    TCA_TAPRIO_SCHED_ENTRY_GATE_MASK,
                    &u32::from(gate.mask).to_ne_bytes(),
                );
                push_rtattr(
                    &mut entry,
                    TCA_TAPRIO_SCHED_ENTRY_INTERVAL,
                    &gate.interval_ns.to_ne_bytes(),
                );
                push_rtattr(&mut entries, TCA_TAPRIO_SCHED_ENTRY | 0x8000, &entry);
            }
            push_rtattr(
                &mut opts,
                TCA_TAPRIO_ATTR_SCHED_ENTRY_LIST | 0x8000,
                &entries,
            );
        }
        if sched.preemptible_queues != 0 {
            for q in 0..4u32 {
                let mut tc_entry = Vec::new();
                push_rtattr(&mut tc_entry, TCA_TAPRIO_TC_ENTRY_INDEX, &q.to_ne_bytes());
                let fp = if sched.preemptible_queues & (1 << q) != 0 {
                    TC_FP_PREEMPTIBLE
                } else {
                    TC_FP_EXPRESS
                };
                push_rtattr(&mut tc_entry, TCA_TAPRIO_TC_ENTRY_FP, &fp.to_ne_bytes());
                push_rtattr(&mut opts, TCA_TAPRIO_ATTR_TC_ENTRY | 0x8000, &tc_entry);
            }
        }
        out.push(build_qdisc_msg(
            link.ifindex,
            0x0100_0000,
            TC_H_ROOT,
            b"taprio\0",
            Some(&opts),
            seq,
            pid,
        ));
    }
    for shaper in &sched.shapers {
        let mut qopt = [0u8; 20];
        qopt[0] = 1;
        qopt[4..8].copy_from_slice(&shaper.high_credit.to_ne_bytes());
        qopt[8..12].copy_from_slice(&shaper.low_credit.to_ne_bytes());
        qopt[12..16].copy_from_slice(&(shaper.idle_slope_kbps as i32).to_ne_bytes());
        qopt[16..20].copy_from_slice(&shaper.send_slope_kbps.to_ne_bytes());
        let mut opts = Vec::new();
        push_rtattr(&mut opts, TCA_CBS_PARMS, &qopt);
        out.push(build_qdisc_msg(
            link.ifindex,
            (0x8001 + u32::from(shaper.queue)) << 16,
            0x0100_0000 | (u32::from(shaper.queue) + 1),
            b"cbs\0",
            Some(&opts),
            seq,
            pid,
        ));
    }
    for q in 0..8u8 {
        if sched.launch_time_queues & (1 << q) != 0 {
            let mut qopt = [0u8; 12];
            qopt[4..8].copy_from_slice(&11i32.to_ne_bytes()); // CLOCK_TAI
            qopt[8..12].copy_from_slice(&TC_ETF_OFFLOAD_ON.to_ne_bytes());
            let mut opts = Vec::new();
            push_rtattr(&mut opts, TCA_ETF_PARMS, &qopt);
            out.push(build_qdisc_msg(
                link.ifindex,
                (0x8010 + u32::from(q)) << 16,
                0x0100_0000 | (u32::from(q) + 1),
                b"etf\0",
                Some(&opts),
                seq,
                pid,
            ));
        }
    }
    if out.is_empty() {
        return software_or_noqueue(net_ns_id, link, seq, pid);
    }
    out
}

/// Build an `NLMSG_ERROR` message carrying `-errno` (negated per netlink
/// convention) followed by an echo of the offending request header.
fn build_error(errno: i32, seq: u32, pid: u32, req: &[u8]) -> Vec<u8> {
    // struct nlmsgerr: error(i32) followed by the offending request. Linux
    // echoes the full aligned request unless NETLINK_CAP_ACK caps it later.
    let mut body = Vec::with_capacity(4 + req.len().max(NLMSG_HDRLEN));
    body.extend_from_slice(&(-errno).to_le_bytes());
    body.extend_from_slice(req);
    if req.len() < NLMSG_HDRLEN {
        body.extend(core::iter::repeat_n(0u8, NLMSG_HDRLEN - req.len()));
    }
    frame_message(NLMSG_ERROR, 0, seq, pid, &body)
}

fn build_ack(seq: u32, req: &[u8]) -> Vec<u8> {
    build_error(0, seq, 0, req)
}

// ── dump entry point ────────────────────────────────────────────────────

/// Enumerate the interfaces the dump should describe. Loopback is synthetic
/// (ifindex 1); every other device reports the ifindex it was given when it
/// registered (`dev_new_index`). Returned as `(link, addrs)` so both dumps
/// share one enumeration.
#[cfg(any(test, feature = "kernel-test"))]
fn enumerate() -> (Vec<LinkInfo>, Vec<AddrInfo>) {
    enumerate_in(0)
}

/// The IPv4 address list used by both RTM_GETADDR and address changes.
/// The initial loopback defaults to 127.0.0.1/8 before registration.
/// Once registered, respect a primary changed or cleared by devinet_ioctl.
fn ipv4_addrs_of(iface: &str) -> Vec<([u8; 4], u8)> {
    let mut addrs: Vec<_> = crate::iface::get_addrs(iface)
        .into_iter()
        .map(|(addr, prefix)| (addr.0, prefix))
        .collect();
    if iface == "lo" {
        let primary = crate::iface::lookup(iface).map_or([127, 0, 0, 1], |lo| lo.ipv4);
        if primary != [0; 4] && !addrs.iter().any(|(addr, _)| *addr == primary) {
            addrs.insert(0, (primary, 8));
        }
    }
    addrs
}

fn builtin_loopback_ipv6() -> crate::ipv6::addrs::Ipv6IfAddr {
    crate::ipv6::addrs::loopback_ifaddr()
}

fn enumerate_in(net_ns_id: u64) -> (Vec<LinkInfo>, Vec<AddrInfo>) {
    let mut links = Vec::new();
    let mut addrs = Vec::new();
    let mut place = devices::Place::default();
    let _ = devices::for_each(net_ns_id, &mut place, &NoSocket, |device| {
        links.push(device.link());
        addrs.append(&mut device.addrs());
        Ok(())
    });
    (links, addrs)
}

/// The `lo` of `net_ns_id`. A namespace made by `copy_net_ns` has its own
/// (`loopback_net_init`), down until configured. That of the initial namespace
/// has ifindex 1, IFF_UP|IFF_LOOPBACK|IFF_RUNNING, ARPHRD_LOOPBACK, MTU 65536.
fn loopback_link(net_ns_id: u64) -> LinkInfo {
    if let Some(lo) = own_loopback(net_ns_id) {
        return LinkInfo {
            ifindex: crate::iface::LOOPBACK_IFINDEX,
            flags: crate::iface::namespace_loopback_snapshot(net_ns_id)
                .map_or(IFF_LOOPBACK, |lo| lo.get_flags()),
            arphrd: ARPHRD_LOOPBACK,
            name: alloc::string::String::from("lo"),
            ifname: lo.ifname.clone(),
            mac: Vec::new(),
            broadcast: Vec::new(),
            mtu: lo.mtu,
            carrier: true,
            tx_queue_len: 1000,
            link_mode: 0,
            netdev_group: 0,
            stats: Some(lo.stats),
            kind: None,
            qdisc: "noqueue",
            nets: (net_ns_id, net_ns_id),
        };
    }
    let ifname = crate::iface::ifname_of("lo");
    let up = IFF_UP | IFF_LOOPBACK | IFF_RUNNING;
    LinkInfo {
        ifindex: 1,
        flags: crate::iface::lookup("lo").map_or(up, |lo| lo.get_flags()),
        arphrd: ARPHRD_LOOPBACK,
        name: alloc::string::String::from("lo"),
        ifname: ifname.clone(),
        mac: Vec::new(),
        broadcast: Vec::new(),
        mtu: 65536,
        carrier: true,
        tx_queue_len: crate::iface::lookup_in(net_ns_id, "lo").map_or(1000, |lo| lo.tx_queue_len),
        link_mode: crate::iface::lookup_in(net_ns_id, "lo").map_or(0, |lo| lo.link_mode),
        netdev_group: crate::iface::lookup_in(net_ns_id, "lo").map_or(0, |lo| lo.netdev_group),
        stats: crate::iface::snapshot_counters_in(net_ns_id)
            .into_iter()
            .find(|stats| *stats.name == *ifname),
        kind: None,
        qdisc: "noqueue",
        nets: (net_ns_id, net_ns_id),
    }
}

/// The `lo` that `net_ns_id` has for itself; the initial namespace has none
/// such.
fn own_loopback(net_ns_id: u64) -> Option<crate::iface::NamespaceLoopback> {
    if net_ns_id == 0 {
        return None;
    }
    crate::iface::namespace_loopback(net_ns_id)
}

/// The IPv4 addresses of [`loopback_link`]: 127.0.0.1/8 at first in the initial
/// namespace, none in another one.
fn loopback_addrs(net_ns_id: u64) -> Vec<AddrInfo> {
    let ifname = match own_loopback(net_ns_id) {
        Some(lo) => lo.ifname,
        None => crate::iface::ifname_of("lo"),
    };
    let mut addrs = addr4::held(net_ns_id, "lo", crate::iface::LOOPBACK_IFINDEX, &ifname);
    // The first address of the initial one is there before the table of addresses.
    let of_the_device = match net_ns_id {
        0 => ipv4_addrs_of("lo").first().copied(),
        _ => None,
    };
    if let Some((addr, prefix_len)) = of_the_device {
        if !addrs.iter().any(|held| held.addr == addr) {
            let first = AddrInfo {
                ifindex: crate::iface::LOOPBACK_IFINDEX,
                prefix_len,
                addr,
                peer: addr,
                secondary: false,
                given: 0,
                label: alloc::string::String::from(&*ifname),
            };
            addrs.insert(0, first);
        }
    }
    addrs
}

/// A registered device of `net_ns_id`, under the ifindex it registered with:
/// the same number the IPv4 stack, SIOCGIFINDEX and sysfs report.
fn link_of(net_ns_id: u64, nic: &crate::iface::NetIfaceSnapshot) -> LinkInfo {
    LinkInfo {
        ifindex: nic.ifindex,
        flags: crate::bonding::dev_flags(&nic.name, nic.uid)
            | if nic.carrier {
                nic.get_flags()
            } else {
                nic.get_flags() & !(IFF_RUNNING | IFF_LOWER_UP)
            },
        arphrd: nic.hatype(),
        name: nic.name.clone(),
        ifname: nic.ifname.clone(),
        mac: nic.dev_addr(),
        broadcast: nic.broadcast_addr(),
        mtu: nic.mtu,
        carrier: nic.carrier,
        tx_queue_len: nic.tx_queue_len,
        link_mode: nic.link_mode,
        netdev_group: nic.netdev_group,
        stats: Some(nic.stats.clone()),
        kind: link_ops::ops_of(&nic.name).map(|ops| ops.kind),
        qdisc: nic
            .tx_backpressure()
            .map_or("noqueue", crate::txq::root_qdisc_id),
        nets: (net_ns_id, net_ns_id),
    }
}

/// The IPv4 addresses of a registered device.
fn addrs_of(nic: &crate::iface::NetIfaceSnapshot) -> Vec<AddrInfo> {
    // Not of a namespace's own `lo`, which is no registered device.
    let mut addrs = addr4::held(0, &nic.name, nic.ifindex, &nic.ifname);
    addrs.retain(|held| held.addr != [0; 4]);
    // Preserve the boot-time primary address for legacy drivers that have
    // not yet mirrored it into the multi-address registry.
    if nic.ipv4 != [0; 4] && !addrs.iter().any(|held| held.addr == nic.ipv4) {
        addrs.push(AddrInfo {
            ifindex: nic.ifindex,
            prefix_len: 24,
            addr: nic.ipv4,
            peer: nic.ipv4,
            secondary: false,
            given: 0,
            label: alloc::string::String::from(&*nic.ifname),
        });
    }
    addrs
}

/// The devices that are in the capability-gated frame-ring registry only, where
/// most hardware drivers register, so that every probed NIC is visible to the
/// control plane exactly once. Physical NICs live in the initial namespace; one
/// that moved is a registered device of another. The frame-ring loopback is the
/// `lo` of that namespace, not a second device.
fn ring_links(net_ns_id: u64) -> Vec<LinkInfo> {
    if net_ns_id != 0 {
        return Vec::new();
    }
    let mut nics = crate::registry().snapshots();
    nics.retain(|nic| !nic.is_loopback && crate::iface::lookup(&nic.name).is_none());
    let link = |nic: crate::InterfaceSnapshot| LinkInfo {
        ifindex: crate::iface::stable_ifindex(&nic.name),
        flags: IFF_BROADCAST | IFF_MULTICAST | if nic.link_up { IFF_UP | IFF_RUNNING } else { 0 },
        arphrd: ARPHRD_ETHER,
        ifname: alloc::sync::Arc::from(nic.name.as_str()),
        name: nic.name,
        mac: nic.mac.to_vec(),
        broadcast: alloc::vec![0xff; 6],
        mtu: nic.mtu,
        carrier: nic.link_up,
        tx_queue_len: 1000,
        link_mode: 0,
        netdev_group: 0,
        stats: None,
        kind: None,
        qdisc: "noqueue",
        nets: (net_ns_id, net_ns_id),
    };
    nics.into_iter().map(link).collect()
}

/// The links of `net_ns_id`, or of the namespace that a sender there asks about.
fn links_seen_from(net_ns_id: u64, target: Option<&(link_ops::LinkNet, i32)>) -> Vec<LinkInfo> {
    let of = target.map_or(net_ns_id, |(net, _)| net.net_ns_id);
    let mut links = enumerate_in(of).0;
    for link in &mut links {
        link.nets.1 = net_ns_id;
    }
    links
}

/// Add an attribute to a finished message.
fn append_attr(message: &mut Vec<u8>, kind: u16, payload: &[u8]) {
    push_rtattr(message, kind, payload);
    let len = message.len() as u32;
    message[0..4].copy_from_slice(&len.to_ne_bytes());
}

/// Add an attribute to a finished message before the others: behind the header of its
/// family, which has `head` bytes.
fn prepend_attr(message: &mut Vec<u8>, head: usize, kind: u16, payload: &[u8]) {
    let mut attr = Vec::new();
    push_rtattr(&mut attr, kind, payload);
    let at = (NLMSG_HDRLEN + nlmsg_align(head)).min(message.len());
    let behind = message.split_off(at);
    message.extend(attr);
    message.extend(behind);
    let len = message.len() as u32;
    message[0..4].copy_from_slice(&len.to_ne_bytes());
}

/// Build the reply message stream for a dump request `req`. Returns one
/// `Vec<u8>` per netlink message (the socket layer delivers each as a
/// separate datagram, matching how the kernel dumps stream over
/// `NETLINK_ROUTE`). `RTM_GETLINK` → an `RTM_NEWLINK` per interface;
/// `RTM_GETADDR` → an `RTM_NEWADDR` per address; both end with `NLMSG_DONE`.
/// Any other request type → a single `NLMSG_ERROR(-EOPNOTSUPP)`.
pub fn build_dump(req: &[u8]) -> Vec<Vec<u8>> {
    build_dump_in(0, req)
}

pub fn build_dump_in(net_ns_id: u64, req: &[u8]) -> Vec<Vec<u8>> {
    build_get_in(net_ns_id, req, false, false, None, true)
}

/// Answer one `RTM_GET*` request: a `NLM_F_DUMP` request runs the Linux
/// dumpit (`dump::run`); otherwise the doit. `strict` is the socket's
/// `NETLINK_GET_STRICT_CHK`, `ext_ack` its `NETLINK_EXT_ACK`; `nets` resolves the
/// namespace that the request asks about; `net_admin` is the reader's
/// `CAP_NET_ADMIN`.
pub(crate) fn build_get_in(
    net_ns_id: u64,
    req: &[u8],
    strict: bool,
    ext_ack: bool,
    nets: Option<&dyn link_ops::LinkNets>,
    net_admin: bool,
) -> Vec<Vec<u8>> {
    let hdr = match parse_hdr(req) {
        Some(h) => h,
        None => return Vec::new(),
    };
    let len = (hdr.len as usize).min(req.len());
    if len < NLMSG_HDRLEN {
        return Vec::new();
    }
    let req = &req[..len];
    // `rtnetlink_rcv_msg`: `nlmsg_flags & NLM_F_DUMP` (either bit) selects
    // the dumpit.
    if hdr.flags & NLM_F_DUMP != 0 && dump::is_dump_type(hdr.msg_type) {
        return dump::run(net_ns_id, req, strict, ext_ack, nets, net_admin);
    }
    let seq = hdr.seq;
    // Replies originate from the kernel netlink endpoint. Linux stamps
    // nlmsg_pid=0; the requester's port ID is not echoed in reply headers.
    let pid = 0;
    let mut out = Vec::new();
    if let Some(answer) = get_one(net_ns_id, req, strict, nets, &mut None) {
        out.push(answer.unwrap_or_else(|errno| build_error(errno, seq, pid, req)));
        return out;
    }
    match hdr.msg_type {
        RTM_GETLINK => {
            // `rtnl_getlink`: IFLA_TARGET_NETNSID names the namespace of the
            // device.
            let parsed = valid_getlink_req(req, strict).and_then(|tb| {
                let attrs = &req[NLMSG_HDRLEN + 16..];
                Ok((tb, link_ops::target_net(nets, net_ns_id, attrs)?))
            });
            let (tb, target) = match parsed {
                Ok(parsed) => parsed,
                Err(errno) => {
                    out.push(build_error(errno, seq, pid, req));
                    return out;
                }
            };
            let links = links_seen_from(net_ns_id, target.as_ref());
            let ifindex = i32::from_ne_bytes(req[20..24].try_into().unwrap_or([0; 4]));
            let requested_name = tb[IFLA_IFNAME as usize]
                .and_then(|(off, len)| crate::iface::ifname_attr(&req[off..off + len]).ok());
            // `rtnl_getlink`: a positive ifindex selects by index only;
            // otherwise IFLA_IFNAME selects by name; with neither the
            // request is malformed (-EINVAL), not a missing device.
            // LINUX-GAP: IFLA_ALT_IFNAME selection is not implemented.
            if ifindex <= 0 && requested_name.is_none() {
                out.push(build_error(EINVAL, seq, pid, req));
                return out;
            }
            let selected = links.iter().find(|link| {
                if ifindex > 0 {
                    link.ifindex == ifindex as u32
                } else {
                    requested_name.is_some_and(|name| *link.ifname == *name)
                }
            });
            if let Some(link) = selected {
                let ext_mask = tb[dump::IFLA_EXT_MASK].map_or(0, |attr| dump::attr_u32(req, attr));
                let brief = ext_mask & RTEXT_FILTER_NAME_ONLY != 0;
                if !brief {
                    crate::iface::linkwatch_sync_dev(&link.name);
                }
                let mut message = build_newlink(link, seq, pid, net_admin, ext_mask);
                clear_multipart(&mut message);
                if let Some((_, id)) = target.as_ref().filter(|_| !brief) {
                    let kind = link_ops::IFLA_TARGET_NETNSID;
                    prepend_attr(&mut message, 16, kind, &id.to_ne_bytes());
                }
                out.push(message);
            } else {
                out.push(build_error(ENODEV, seq, pid, req));
            }
        }
        RTM_GETROUTE => {
            let (links, _addrs) = enumerate_in(net_ns_id);
            // `rtnetlink_rcv_msg` dispatches a doit by family; a family
            // without an RTM_GETROUTE doit (AF_UNSPEC) answers -EOPNOTSUPP.
            // LINUX-GAP: ipmr_rtm_getroute / ip6mr_rtm_getroute are not
            // implemented.
            let family = req.get(NLMSG_HDRLEN).copied();
            if family == Some(AF_INET6) {
                let answer = getroute6::answer(net_ns_id, &links, req, strict, nets, seq, pid);
                out.push(answer.unwrap_or_else(|errno| build_error(errno, seq, pid, req)));
                return out;
            }
            if family != Some(AF_INET) {
                out.push(build_error(EOPNOTSUPP, seq, pid, req));
                return out;
            }
            let tb = match valid_getroute_req(req, strict) {
                Ok(tb) => tb,
                Err(errno) => {
                    out.push(build_error(errno, seq, pid, req));
                    return out;
                }
            };
            // `inet_rtm_getroute`: `nla_get_in_addr_default(tb[RTA_DST], 0)`
            // — an absent RTA_DST looks up 0.0.0.0, it is not an error. The
            // policy guarantees a present RTA_DST carries four bytes.
            let dst = tb[RTA_DST as usize]
                .and_then(|(off, _)| req[off..off + 4].try_into().ok())
                .unwrap_or([0; 4]);
            let dst = crate::ipv4::Ipv4Addr(dst);
            const RTM_F_FIB_MATCH: u32 = 0x2000;
            let rtm_flags = req
                .get(NLMSG_HDRLEN + 8..NLMSG_HDRLEN + 12)
                .and_then(|b| <[u8; 4]>::try_from(b).ok())
                .map_or(0, u32::from_ne_bytes);
            let attr4 = |kind: u16| {
                tb[kind as usize]
                    .and_then(|(off, _)| req.get(off..off + 4))
                    .and_then(|b| <[u8; 4]>::try_from(b).ok())
            };
            // `flowi4_oif = nla_get_u32(tb[RTA_OIF])`; `flowi4_saddr` from RTA_SRC.
            let oif = attr4(RTA_OIF).map_or(0, u32::from_ne_bytes);
            let src = attr4(RTA_SRC);
            let ask = match asked_flow(req, &tb, src, nets) {
                Ok(sent) => RouteQuery {
                    dst: dst.0,
                    src,
                    oif,
                    iif: attr4(RTA_IIF).map_or(0, u32::from_ne_bytes),
                    flags: rtm_flags,
                    sent,
                },
                Err(errno) => {
                    out.push(build_error(errno, seq, pid, req));
                    return out;
                }
            };
            if rtm_flags & RTM_F_FIB_MATCH != 0 {
                // `fib_dump_info` of the FIB entry the lookup matched.
                let bound = links.iter().find(|link| link.ifindex == oif && oif != 0);
                if oif != 0 && bound.is_none() {
                    out.push(build_error(ENODEV, seq, pid, req));
                    return out;
                }
                let flow = crate::route::Flow4 {
                    oif: bound.map(|link| link.name.as_str()),
                    ..crate::route::Flow4::sent(net_ns_id, dst.0, &ask.sent)
                };
                match crate::route::find(&flow) {
                    Ok(alias) => {
                        let link = links.iter().find(|link| link.name == alias.route.iface);
                        let through_object = alias.nh.as_ref().map(|_| 0);
                        if let Some(ifindex) = through_object.or(link.map(|link| link.ifindex)) {
                            let mut message = build_newroute(&alias, ifindex, seq, pid);
                            clear_multipart(&mut message);
                            let fits = via_nexthop::check_answer(alias.nh.as_deref(), &message);
                            out.push(match fits {
                                Ok(()) => message,
                                Err(errno) => build_error(errno, seq, pid, req),
                            });
                        } else {
                            out.push(build_error(ENODEV, seq, pid, req));
                        }
                    }
                    Err(why) => {
                        // A forced on-link output with no FIB entry has no
                        // fib_info to dump (inet_rtm_getroute).
                        let errno = if bound.is_some() {
                            narf_lib::errno::EHOSTUNREACH as i32
                        } else {
                            crate::route::no_route_errno(why)
                        };
                        out.push(build_error(errno, seq, pid, req));
                    }
                }
                return out;
            }
            match getroute(net_ns_id, &links, &ask, nets) {
                Ok(route) => out.push(build_cloned_route(&route, seq, pid)),
                Err(errno) => out.push(build_error(errno, seq, pid, req)),
            }
        }
        stats::RTM_GETSTATS => {
            let reply = stats::get(net_ns_id, req, seq, strict);
            out.push(reply.unwrap_or_else(|errno| build_error(errno, seq, pid, req)));
        }
        // These are for dumps alone.
        addr_groups::RTM_GETMULTICAST | addr_groups::RTM_GETANYCAST | neightbl::RTM_GETNEIGHTBL => {
            out.push(build_error(EOPNOTSUPP, seq, pid, req));
        }
        // LINUX-GAP: other RTM_GET* doits (neigh_get, tc_get_qdisc, ...) are
        // not implemented; a request without NLM_F_DUMP is answered with the
        // (non-strict) dump.
        msg_type if dump::is_dump_type(msg_type) => {
            return dump::run(net_ns_id, req, false, ext_ack, nets, net_admin);
        }
        _ => {
            out.push(build_error(EOPNOTSUPP, seq, pid, req));
        }
    }
    out
}

/// The answer of a doit to `req`, a `RTM_GET*` without `NLM_F_DUMP`, whose errors have a
/// text, which is left in `msg`. `None` for the other requests.
fn get_one(
    net_ns_id: u64,
    req: &[u8],
    strict: bool,
    nets: Option<&dyn link_ops::LinkNets>,
    msg: &mut Option<&'static str>,
) -> Option<Result<Vec<u8>, i32>> {
    let hdr = parse_hdr(req)?;
    let family = *req.get(NLMSG_HDRLEN)?;
    Some(match (hdr.msg_type, family) {
        (RTM_GETADDRLABEL, AF_INET6) => addrlabel::get(net_ns_id, req, strict, hdr.seq, msg),
        (RTM_GETADDRLABEL, _) => Err(EOPNOTSUPP),
        (RTM_GETADDR, AF_INET6) => addr6::get(net_ns_id, req, strict, nets, hdr.seq, msg),
        (RTM_GETADDR, _) => Err(EOPNOTSUPP),
        (netconf::RTM_GETNETCONF, AF_INET) => netconf4::get(net_ns_id, req, strict, hdr.seq, msg),
        (netconf::RTM_GETNETCONF, AF_INET6) => netconf::get(net_ns_id, req, strict, hdr.seq, msg),
        (netconf::RTM_GETNETCONF, _) => Err(EOPNOTSUPP),
        (RTM_GETMDB, dump::AF_BRIDGE) => mdb::get(net_ns_id, req, hdr.seq, msg),
        (RTM_GETMDB, _) => Err(EOPNOTSUPP),
        (RTM_GETNEXTHOP, _) => nexthop::get(net_ns_id, req, &hdr, msg),
        (RTM_GETNEXTHOPBUCKET, _) => nexthop::get_bucket(net_ns_id, req, &hdr, msg),
        _ => return None,
    })
}

/// The route `ip_route_output_key_hash_rcu` produces for an RTM_GETROUTE
/// query, as `rt_fill_info` reports it.
struct ClonedRoute {
    dst: [u8; 4],
    /// RTA_SRC when the query named one; then no RTA_PREFSRC is reported.
    src: Option<[u8; 4]>,
    prefsrc: [u8; 4],
    gateway: Option<crate::route::Gateway>,
    metrics: Metrics,
    oif: u32,
    /// The device that the packets came in from, for an input route.
    iif: Option<u32>,
    table: u32,
    rtn_type: u8,
    tos: u8,
    mark: u32,
    /// As the reader numbers it.
    uid: Option<u32>,
    /// What an ICMP error said of the way.
    known: Option<crate::ip_pmtu::PathMtu>,
}

/// What an RTM_GETROUTE asks for.
struct RouteQuery {
    dst: [u8; 4],
    src: Option<[u8; 4]>,
    oif: u32,
    iif: u32,
    /// `rtm_flags`.
    flags: u32,
    sent: crate::route::SocketFlow,
}

/// `INVALID_UID`: that of packets which came in, unless the request names one, and
/// of a user that the sender's namespace has not. It is not shown.
const NO_USER: u32 = u32::MAX;

/// `inet_rtm_getroute`, `inet6_rtm_getroute`: the packets that the request asks the
/// route of.
fn asked_flow(
    req: &[u8],
    tb: &dump::Tb,
    src: Option<[u8; 4]>,
    nets: Option<&dyn link_ops::LinkNets>,
) -> Result<crate::route::SocketFlow, i32> {
    const RTA_MARK: usize = 16;
    const RTA_UID: usize = 25;
    const RTA_IP_PROTO: usize = 27;
    const RTA_SPORT: usize = 28;
    const RTA_DPORT: usize = 29;
    let raw = |kind: usize| tb[kind].and_then(|(at, len)| req.get(at..at + len));
    let word = |kind: usize| {
        let raw = raw(kind)?.get(..4)?;
        Some(u32::from_ne_bytes(raw.try_into().ok()?))
    };
    // Ports are in network byte order.
    let port = |kind: usize| match raw(kind) {
        Some([a, b, ..]) => u16::from_be_bytes([*a, *b]),
        _ => 0,
    };
    // `rtm_getroute_parse_ip_proto`: TCP, UDP and the family's ICMP. Linux looks
    // up a request without one as UDP to IPv4, and as no protocol to IPv6.
    let (icmp, none) = if req.get(NLMSG_HDRLEN).copied() == Some(AF_INET6) {
        (58, 0)
    } else {
        (1, crate::pkt::IP_PROTO_UDP)
    };
    let proto = raw(RTA_IP_PROTO).and_then(|raw| raw.first().copied());
    if proto.is_some_and(|proto| !matches!(proto, 6 | 17) && proto != icmp) {
        return Err(EOPNOTSUPP);
    }
    let arrived = word(usize::from(RTA_IIF)).is_some_and(|iif| iif != 0);
    let uid = match (word(RTA_UID), nets) {
        (Some(uid), Some(nets)) => nets.uid_from_user(uid)?.unwrap_or(NO_USER),
        (Some(uid), None) => uid,
        (None, _) if arrived => NO_USER,
        (None, nets) => nets.map_or(0, |nets| nets.sender_uid()),
    };
    Ok(crate::route::SocketFlow {
        by: crate::route::RouteBy {
            mark: word(RTA_MARK).unwrap_or(0),
            uid,
            // `flowi4_dscp` from rtm_tos.
            tos: req.get(NLMSG_HDRLEN + 3).copied().unwrap_or(0) & 0xfc,
        },
        src: src.unwrap_or([0; 4]),
        proto: proto.unwrap_or(none),
        sport: port(RTA_SPORT),
        dport: port(RTA_DPORT),
    })
}

/// The lookup behind `inet_rtm_getroute`: with RTA_IIF that of a packet which
/// came in there, which a host that does not forward leads nowhere
/// (`EHOSTUNREACH`), else that of one from here. A local
/// destination is an RTN_LOCAL route through lo in the local table; with
/// RTA_OIF only that device's routes count, and without one the destination
/// is on-link there (`route_lookup_oif_in`); an unknown oif is -ENODEV and no
/// route -ENETUNREACH.
fn getroute(
    net_ns_id: u64,
    links: &[LinkInfo],
    ask: &RouteQuery,
    nets: Option<&dyn link_ops::LinkNets>,
) -> Result<ClonedRoute, i32> {
    const RTM_F_LOOKUP_TABLE: u32 = 0x1000;
    let (dst, src, oif) = (crate::ipv4::Ipv4Addr(ask.dst), ask.src, ask.oif);
    let by = ask.sent.by;
    let tos = by.tos;
    let from = match ask.iif {
        0 => None,
        iif => {
            let link = links.iter().find(|link| link.ifindex == iif);
            Some(link.ok_or(ENODEV)?.name.as_str())
        }
    };
    let uid = nets
        .filter(|_| by.uid != NO_USER)
        .map(|nets| nets.uid_to_user(by.uid));
    let shown = ClonedRoute {
        dst: dst.0,
        src,
        prefsrc: src.unwrap_or([0; 4]),
        gateway: None,
        metrics: Metrics::default(),
        oif: 1,
        iif: from.map(|_| ask.iif),
        table: crate::route::TABLE_LOCAL,
        rtn_type: RTN_LOCAL,
        tos,
        mark: by.mark,
        uid,
        known: None,
    };
    // `ip_route_output_key_hash_rcu`: no destination is the loopback address
    // (`fl4->daddr = fl4->saddr = htonl(INADDR_LOOPBACK)`), a local route.
    if dst.0 == [0; 4] || crate::iface::is_local_addr_in(net_ns_id, dst.0) {
        let local = if dst.0 == [0; 4] {
            [127, 0, 0, 1]
        } else {
            dst.0
        };
        return Ok(ClonedRoute {
            prefsrc: src.unwrap_or(local),
            ..shown
        });
    }
    if from.is_some_and(|dev| !narf_lib::sysctl::ipv4::device_forwarding(dev)) {
        return Err(narf_lib::errno::EHOSTUNREACH as i32);
    }
    let bound = match oif {
        0 => None,
        oif => {
            let link = links.iter().find(|link| link.ifindex == oif);
            Some(link.ok_or(ENODEV)?.name.as_str())
        }
    };
    let mut flow = crate::route::Flow4 {
        oif: bound,
        ..crate::route::Flow4::sent(net_ns_id, dst.0, &ask.sent)
    };
    if let Some(dev) = from {
        // `ip_route_input_rcu`.
        flow.iif = dev;
        flow.input = true;
        flow.uid = 0;
    }
    let result = crate::route::route_output(&flow).map_err(crate::route::no_route_errno)?;
    // None for a destination that is only taken to be on the link.
    let alias = crate::route::find(&flow).ok();
    let table = match ask.flags & RTM_F_LOOKUP_TABLE {
        0 => crate::route::TABLE_MAIN,
        _ => alias.as_ref().map_or(0, |alias| alias.route.table),
    };
    let oif = links
        .iter()
        .find(|link| link.name == result.iface)
        .map(|link| link.ifindex)
        .ok_or(ENODEV)?;
    Ok(ClonedRoute {
        prefsrc: src.unwrap_or(result.src.0),
        gateway: result.gateway,
        metrics: alias.map(|alias| alias.metrics.get()).unwrap_or_default(),
        oif,
        table,
        rtn_type: RTN_UNICAST,
        known: crate::ip_pmtu::known(net_ns_id, dst.0),
        ..shown
    })
}

/// `rt_fill_info` for an output route: rtm_dst_len 32, RTPROT_UNSPEC,
/// RT_SCOPE_UNIVERSE, RTM_F_CLONED; RTA_TABLE, RTA_DST, [RTA_SRC], RTA_OIF,
/// RTA_PREFSRC (unless the query fixed the source, or for an input route),
/// [RTA_GATEWAY or RTA_VIA], [RTA_METRICS], [RTA_MARK], [RTA_UID], [RTA_IIF] and
/// RTA_CACHEINFO, in that order.
fn build_cloned_route(route: &ClonedRoute, seq: u32, pid: u32) -> Vec<u8> {
    const RTM_F_CLONED: u32 = 0x200;
    let mut body = Vec::new();
    body.push(AF_INET);
    body.push(32); // rtm_dst_len
    body.push(if route.src.is_some() { 32 } else { 0 }); // rtm_src_len
    body.push(route.tos); // rtm_tos
    body.push(table_byte(route.table));
    body.push(0); // rtm_protocol RTPROT_UNSPEC
    body.push(0); // rtm_scope RT_SCOPE_UNIVERSE
    body.push(route.rtn_type);
    body.extend_from_slice(&RTM_F_CLONED.to_ne_bytes());
    push_rtattr(&mut body, RTA_TABLE, &route.table.to_ne_bytes());
    push_rtattr(&mut body, RTA_DST, &route.dst);
    if let Some(src) = route.src {
        push_rtattr(&mut body, RTA_SRC, &src);
    }
    push_rtattr(&mut body, RTA_OIF, &route.oif.to_ne_bytes());
    if route.src.is_none() && route.iif.is_none() {
        push_rtattr(&mut body, RTA_PREFSRC, &route.prefsrc);
    }
    if let Some(gateway) = route.gateway {
        next_hop::push_gateway4(&mut body, gateway);
    }
    cached4::with_known(route.metrics, route.known.as_ref()).push(&mut body);
    const RTA_MARK: u16 = 16;
    const RTA_UID: u16 = 25;
    if route.mark != 0 {
        push_rtattr(&mut body, RTA_MARK, &route.mark.to_ne_bytes());
    }
    if let Some(uid) = route.uid {
        push_rtattr(&mut body, RTA_UID, &uid.to_ne_bytes());
    }
    if let Some(iif) = route.iif {
        push_rtattr(&mut body, RTA_IIF, &iif.to_ne_bytes());
    }
    cached4::push_cacheinfo(&mut body, route.known.as_ref());
    frame_message(RTM_NEWROUTE, 0, seq, pid, &body)
}

/// `rtnl_valid_getlink_req` (net/core/rtnetlink.c).
fn valid_getlink_req(req: &[u8], strict: bool) -> Result<dump::Tb, i32> {
    let mut extack = dump::ExtAck::default();
    if req.len() < NLMSG_HDRLEN + 16 {
        return Err(EINVAL);
    }
    if !strict {
        return dump::nlmsg_parse(
            req,
            16,
            &dump::IFLA_POLICY,
            dump::NL_VALIDATE_LIBERAL,
            &mut extack,
        );
    }
    // __ifi_pad, ifi_type, ifi_flags, ifi_change.
    if req[NLMSG_HDRLEN + 1] != 0
        || req[NLMSG_HDRLEN + 2..NLMSG_HDRLEN + 4] != [0, 0]
        || req[NLMSG_HDRLEN + 8..NLMSG_HDRLEN + 16] != [0; 8]
    {
        return Err(EINVAL);
    }
    let tb = dump::nlmsg_parse(
        req,
        16,
        &dump::IFLA_POLICY,
        dump::NL_VALIDATE_DEPRECATED_STRICT,
        &mut extack,
    )?;
    // IFLA_IFNAME, IFLA_EXT_MASK, IFLA_TARGET_NETNSID, IFLA_ALT_IFNAME.
    if tb
        .iter()
        .enumerate()
        .any(|(i, attr)| attr.is_some() && !matches!(i, 3 | 29 | 46 | 53))
    {
        return Err(EINVAL);
    }
    Ok(tb)
}

/// `inet_rtm_valid_getroute_req` (net/ipv4/route.c) and, for a request of IPv6,
/// `inet6_rtm_valid_getroute_req` (net/ipv6/route.c).
fn valid_getroute_req(req: &[u8], strict: bool) -> Result<dump::Tb, i32> {
    const RTM_F_NOTIFY: u32 = 0x100;
    const RTM_F_FIB_MATCH: u32 = 0x2000;
    const RTM_F_LOOKUP_TABLE: u32 = 0x1000;
    let mut extack = dump::ExtAck::default();
    if req.len() < NLMSG_HDRLEN + 12 {
        return Err(EINVAL);
    }
    // The policy, the length of an address, the flags, and the last of the
    // attributes that only one family has (RTA_FLOWLABEL).
    let (policy, host, known, label) = if req[NLMSG_HDRLEN] == AF_INET6 {
        (&dump::RTM_IPV6_POLICY, 128, RTM_F_FIB_MATCH, 31)
    } else {
        let known = RTM_F_NOTIFY | RTM_F_LOOKUP_TABLE | RTM_F_FIB_MATCH;
        (&dump::RTM_IPV4_POLICY, 32, known, 0)
    };
    if !strict {
        return dump::nlmsg_parse(req, 12, policy, dump::NL_VALIDATE_LIBERAL, &mut extack);
    }
    let dst_len = req[NLMSG_HDRLEN + 1];
    let src_len = req[NLMSG_HDRLEN + 2];
    // rtm_table, rtm_protocol, rtm_scope, rtm_type.
    if (src_len != 0 && src_len != host)
        || (dst_len != 0 && dst_len != host)
        || req[NLMSG_HDRLEN + 4..NLMSG_HDRLEN + 8] != [0; 4]
    {
        return Err(EINVAL);
    }
    let flags = u32::from_ne_bytes(
        req[NLMSG_HDRLEN + 8..NLMSG_HDRLEN + 12]
            .try_into()
            .unwrap_or([0; 4]),
    );
    if flags & !known != 0 {
        return Err(EINVAL);
    }
    let tb = dump::nlmsg_parse(
        req,
        12,
        policy,
        dump::NL_VALIDATE_DEPRECATED_STRICT,
        &mut extack,
    )?;
    // RTA_SRC (2) / RTA_DST (1) require the matching header length.
    if (tb[2].is_some() && src_len == 0) || (tb[1].is_some() && dst_len == 0) {
        return Err(EINVAL);
    }
    // RTA_IIF RTA_OIF RTA_SRC RTA_DST RTA_IP_PROTO RTA_SPORT RTA_DPORT
    // RTA_MARK RTA_UID, and for IPv6 RTA_FLOWLABEL.
    if tb
        .iter()
        .enumerate()
        .filter(|(i, attr)| attr.is_some() && *i != label)
        .any(|(i, _)| !matches!(i, 1 | 2 | 3 | 4 | 16 | 25 | 27 | 28 | 29))
    {
        return Err(EINVAL);
    }
    Ok(tb)
}

/// Linux builds an RTM_NEWADDR / RTM_DELADDR notification from the address
/// itself (`rtmsg_ifa` → `inet_fill_ifaddr`), so it always carries IFA_FLAGS
/// and IFA_CACHEINFO. NARF echoes the request, which need carry neither;
/// append them the way `rtm_to_ifaddr` + `set_ifa_lifetime` would have
/// derived them: flags from `ifa_flags` when IFA_FLAGS was absent, and a
/// request without IFA_CACHEINFO has infinite lifetimes, i.e. is
/// IFA_F_PERMANENT.
fn complete_addr_notification(message: &mut Vec<u8>) {
    const IFADDRMSG_LEN: usize = 8;
    if message.len() < NLMSG_HDRLEN + IFADDRMSG_LEN {
        return;
    }
    let has_cacheinfo = find_attr(message, IFADDRMSG_LEN, IFA_CACHEINFO).is_some();
    if find_attr(message, IFADDRMSG_LEN, IFA_FLAGS).is_none() {
        let mut flags = u32::from(message[NLMSG_HDRLEN + 2]);
        if !has_cacheinfo {
            flags |= IFA_F_PERMANENT;
        }
        push_rtattr(message, IFA_FLAGS, &flags.to_ne_bytes());
    }
    if !has_cacheinfo {
        push_rtattr(
            message,
            IFA_CACHEINFO,
            &ifa_cacheinfo(INFINITY_LIFE_TIME, INFINITY_LIFE_TIME),
        );
    }
    let len = message.len() as u32;
    message[0..4].copy_from_slice(&len.to_ne_bytes());
}

/// `ip_fib_metrics_init`: the metrics that an RTM_NEWROUTE gives its route.
fn asked_metrics(request: &[u8], msg: &mut Option<&'static str>) -> Result<Metrics, i32> {
    let raw = find_attr(request, 12, RTA_METRICS);
    raw.map_or(Ok(Metrics::default()), |raw| Metrics::parse(raw, msg))
}

pub(crate) fn find_attr(request: &[u8], fixed_len: usize, kind: u16) -> Option<&[u8]> {
    find_nla(request.get(NLMSG_HDRLEN + fixed_len..)?, kind)
}

/// `nla_find`: the payload of the first attribute `kind` in `request`.
fn find_nla(request: &[u8], kind: u16) -> Option<&[u8]> {
    let mut offset = 0;
    while offset + 4 <= request.len() {
        let len = u16::from_ne_bytes(request[offset..offset + 2].try_into().ok()?) as usize;
        let attr_kind =
            u16::from_ne_bytes(request[offset + 2..offset + 4].try_into().ok()?) & 0x3FFF;
        if len < 4 || offset + len > request.len() {
            return None;
        }
        if attr_kind == kind {
            return Some(&request[offset + 4..offset + len]);
        }
        offset += rta_align(len);
    }
    None
}

fn for_each_nla(raw: &[u8], mut f: impl FnMut(u16, &[u8]) -> Result<(), i32>) -> Result<(), i32> {
    let mut offset = 0usize;
    while offset < raw.len() {
        if offset + 4 > raw.len() {
            return Err(EINVAL);
        }
        let len =
            u16::from_ne_bytes(raw[offset..offset + 2].try_into().map_err(|_| EINVAL)?) as usize;
        let kind = u16::from_ne_bytes(raw[offset + 2..offset + 4].try_into().map_err(|_| EINVAL)?)
            & 0x3FFF;
        if len < 4 || offset + len > raw.len() {
            return Err(EINVAL);
        }
        f(kind, &raw[offset + 4..offset + len])?;
        offset = offset.saturating_add(rta_align(len));
    }
    Ok(())
}

/// `for_each_nla` collecting borrowed `(type, payload)` pairs.
fn nla_list(raw: &[u8]) -> Result<Vec<(u16, &[u8])>, i32> {
    let mut out = Vec::new();
    let mut offset = 0usize;
    while offset < raw.len() {
        if offset + 4 > raw.len() {
            return Err(EINVAL);
        }
        let len = usize::from(u16::from_ne_bytes([raw[offset], raw[offset + 1]]));
        let kind = u16::from_ne_bytes([raw[offset + 2], raw[offset + 3]]) & 0x3FFF;
        if len < 4 || offset + len > raw.len() {
            return Err(EINVAL);
        }
        out.push((kind, &raw[offset + 4..offset + len]));
        offset = offset.saturating_add(rta_align(len));
    }
    Ok(out)
}

fn queue_from_tcmsg(parent: u32, handle: u32) -> Result<u8, i32> {
    let q = if parent != TC_H_ROOT && (parent & 0xFFFF) >= 1 {
        (parent & 0xFFFF) - 1
    } else if handle != 0 && (handle & 0xFFFF) >= 1 {
        (handle & 0xFFFF) - 1
    } else {
        0
    };
    u8::try_from(q).ok().filter(|&q| q < 8).ok_or(EINVAL)
}

fn parse_taprio_options(
    options: &[u8],
    existing: &crate::nic::TrafficSchedule,
) -> Result<crate::nic::TrafficSchedule, i32> {
    let mut base_time_ns = existing.base_time_ns;
    let mut cycle_ns: Option<u32> = None;
    let mut flags: u32 = 0;
    let mut gates = Vec::new();
    let mut tc_queues = [0u8; 16];
    for (tc, mask) in tc_queues.iter_mut().enumerate() {
        if tc < 8 {
            *mask = 1u8 << tc;
        }
    }
    let mut preemptible_queues = 0u8;
    let mut saw_tc_entries = false;

    for_each_nla(options, |kind, payload| {
        match kind {
            TCA_TAPRIO_ATTR_PRIOMAP => {
                // struct tc_mqprio_qopt (82 bytes): num_tc(u8), prio_tc_map([u8;16]),
                // hw(u8), count([u16;16] at 18..50), offset([u16;16] at 50..82).
                if payload.len() < 82 {
                    return Err(EINVAL);
                }
                let num_tc = usize::from(payload[0]);
                if num_tc > 16 {
                    return Err(EINVAL);
                }
                let mut any_count = false;
                for tc in 0..num_tc {
                    let count = u16::from_ne_bytes(
                        payload[18 + tc * 2..20 + tc * 2]
                            .try_into()
                            .map_err(|_| EINVAL)?,
                    );
                    let off = u16::from_ne_bytes(
                        payload[50 + tc * 2..52 + tc * 2]
                            .try_into()
                            .map_err(|_| EINVAL)?,
                    );
                    if count > 0 {
                        any_count = true;
                        let mut mask = 0u8;
                        for q in off..off.saturating_add(count) {
                            if q >= 8 {
                                return Err(EINVAL);
                            }
                            mask |= 1u8 << q;
                        }
                        tc_queues[tc] = mask;
                    }
                }
                if !any_count {
                    for (tc, mask) in tc_queues.iter_mut().enumerate() {
                        *mask = if tc < num_tc && tc < 8 { 1u8 << tc } else { 0 };
                    }
                }
            }
            TCA_TAPRIO_ATTR_SCHED_BASE_TIME => {
                if payload.len() != 8 {
                    return Err(EINVAL);
                }
                let raw = i64::from_ne_bytes(payload.try_into().map_err(|_| EINVAL)?);
                if raw < 0 {
                    return Err(EINVAL);
                }
                base_time_ns = raw as u64;
            }
            TCA_TAPRIO_ATTR_SCHED_CYCLE_TIME => {
                if payload.len() != 8 {
                    return Err(EINVAL);
                }
                let raw = i64::from_ne_bytes(payload.try_into().map_err(|_| EINVAL)?);
                if raw < 0 || raw > i64::from(u32::MAX) {
                    return Err(EINVAL);
                }
                cycle_ns = Some(raw as u32);
            }
            TCA_TAPRIO_ATTR_SCHED_CLOCKID | TCA_TAPRIO_ATTR_TXTIME_DELAY => {
                if payload.len() != 4 {
                    return Err(EINVAL);
                }
            }
            TCA_TAPRIO_ATTR_SCHED_CYCLE_TIME_EXTENSION => {
                if payload.len() != 8 {
                    return Err(EINVAL);
                }
            }
            TCA_TAPRIO_ATTR_FLAGS => {
                if payload.len() != 4 {
                    return Err(EINVAL);
                }
                flags = u32::from_ne_bytes(payload.try_into().map_err(|_| EINVAL)?);
                if flags & !(TCA_TAPRIO_ATTR_FLAG_TXTIME_ASSIST | TCA_TAPRIO_ATTR_FLAG_FULL_OFFLOAD)
                    != 0
                {
                    return Err(EINVAL);
                }
            }
            TCA_TAPRIO_ATTR_SCHED_ENTRY_LIST => {
                for_each_nla(payload, |entry_kind, entry_payload| {
                    if entry_kind != TCA_TAPRIO_SCHED_ENTRY {
                        return Err(EINVAL);
                    }
                    let mut mask: Option<u8> = None;
                    let mut interval_ns: Option<u32> = None;
                    for_each_nla(entry_payload, |sub_kind, sub_payload| {
                        match sub_kind {
                            TCA_TAPRIO_SCHED_ENTRY_INDEX => {
                                if sub_payload.len() != 4 {
                                    return Err(EINVAL);
                                }
                            }
                            TCA_TAPRIO_SCHED_ENTRY_CMD => {
                                if sub_payload.len() != 1 || sub_payload[0] > 2 {
                                    return Err(EINVAL);
                                }
                            }
                            TCA_TAPRIO_SCHED_ENTRY_GATE_MASK => {
                                if sub_payload.len() != 4 {
                                    return Err(EINVAL);
                                }
                                let raw =
                                    u32::from_ne_bytes(sub_payload.try_into().map_err(|_| EINVAL)?);
                                mask = Some(u8::try_from(raw).map_err(|_| EINVAL)?);
                            }
                            TCA_TAPRIO_SCHED_ENTRY_INTERVAL => {
                                if sub_payload.len() != 4 {
                                    return Err(EINVAL);
                                }
                                interval_ns = Some(u32::from_ne_bytes(
                                    sub_payload.try_into().map_err(|_| EINVAL)?,
                                ));
                            }
                            _ => return Err(EINVAL),
                        }
                        Ok(())
                    })?;
                    gates.push(crate::nic::Gate {
                        mask: mask.ok_or(EINVAL)?,
                        interval_ns: interval_ns.ok_or(EINVAL)?,
                    });
                    Ok(())
                })?;
            }
            TCA_TAPRIO_ATTR_TC_ENTRY => {
                saw_tc_entries = true;
                let mut tc_index: Option<usize> = None;
                let mut fp: Option<u32> = None;
                for_each_nla(payload, |sub_kind, sub_payload| {
                    match sub_kind {
                        TCA_TAPRIO_TC_ENTRY_INDEX => {
                            if sub_payload.len() != 4 {
                                return Err(EINVAL);
                            }
                            let idx =
                                u32::from_ne_bytes(sub_payload.try_into().map_err(|_| EINVAL)?)
                                    as usize;
                            if idx >= 16 {
                                return Err(EINVAL);
                            }
                            tc_index = Some(idx);
                        }
                        TCA_TAPRIO_TC_ENTRY_MAX_SDU => {
                            if sub_payload.len() != 4 {
                                return Err(EINVAL);
                            }
                        }
                        TCA_TAPRIO_TC_ENTRY_FP => {
                            if sub_payload.len() != 4 {
                                return Err(EINVAL);
                            }
                            let val =
                                u32::from_ne_bytes(sub_payload.try_into().map_err(|_| EINVAL)?);
                            if !matches!(val, TC_FP_EXPRESS | TC_FP_PREEMPTIBLE) {
                                return Err(EINVAL);
                            }
                            fp = Some(val);
                        }
                        _ => return Err(EINVAL),
                    }
                    Ok(())
                })?;
                let idx = tc_index.ok_or(EINVAL)?;
                if fp == Some(TC_FP_PREEMPTIBLE) {
                    preemptible_queues |= tc_queues[idx];
                }
            }
            _ => {}
        }
        Ok(())
    })?;

    let computed_cycle = gates
        .iter()
        .try_fold(0u32, |acc, g| acc.checked_add(g.interval_ns))
        .ok_or(EINVAL)?;
    let cycle_ns = match cycle_ns {
        Some(0) | None => computed_cycle,
        Some(c) => c,
    };
    let mut launch_time_queues = existing.launch_time_queues;
    if flags & TCA_TAPRIO_ATTR_FLAG_TXTIME_ASSIST != 0 && launch_time_queues == 0 {
        launch_time_queues = 0x01;
    }
    Ok(crate::nic::TrafficSchedule {
        base_time_ns,
        cycle_ns,
        gates,
        shapers: existing.shapers.clone(),
        launch_time_queues,
        preemptible_queues: if saw_tc_entries {
            preemptible_queues
        } else {
            existing.preemptible_queues
        },
    })
}

/// Linux `mqprio_init` option handling (`mqprio_parse_opt`,
/// `mqprio_validate_qopt`, `mqprio_parse_nlattr`, `mqprio_parse_tc_entry`)
/// for an offloaded (`hw`) root qdisc. NARF has no software mqprio (no
/// netdev TC → txq mapping), so `hw == 0` is -EOPNOTSUPP once the Linux
/// validation passed.
fn parse_mqprio(opt: &[u8]) -> Result<crate::nic::Mqprio, i32> {
    use crate::nic::{
        Mqprio, TC_MQPRIO_F_MAX_RATE, TC_MQPRIO_F_MIN_RATE, TC_MQPRIO_F_MODE, TC_MQPRIO_F_SHAPER,
        TC_MQPRIO_HW_OFFLOAD_TCS, TC_MQPRIO_SHAPER_BW_RATE,
    };
    // `nla_len(opt) < sizeof(*qopt)`.
    if opt.len() < 82 {
        return Err(EINVAL);
    }
    let mut m = Mqprio {
        num_tc: opt[0],
        // `qopt->hw` is clamped to TC_MQPRIO_HW_OFFLOAD_MAX.
        hw: opt[17].min(TC_MQPRIO_HW_OFFLOAD_TCS),
        ..Mqprio::default()
    };
    m.prio_tc_map.copy_from_slice(&opt[1..17]);
    for tc in 0..16 {
        m.count[tc] = u16::from_ne_bytes([opt[18 + tc * 2], opt[19 + tc * 2]]);
        m.offset[tc] = u16::from_ne_bytes([opt[50 + tc * 2], opt[51 + tc * 2]]);
    }
    if m.num_tc > 16 || m.prio_tc_map.iter().any(|tc| *tc >= m.num_tc) {
        return Err(EINVAL);
    }
    let attrs = opt.get(84..).unwrap_or(&[]);
    if attrs.len() >= 4 && m.hw == 0 {
        return Err(EINVAL);
    }
    if m.hw == 0 {
        return Err(EOPNOTSUPP);
    }
    let mut tb: [Option<&[u8]>; 6] = [None; 6];
    let mut entries = Vec::new();
    if attrs.len() >= 4 {
        for (kind, payload) in nla_list(attrs)? {
            match kind {
                TCA_MQPRIO_TC_ENTRY => entries.push(payload),
                1..=4 => tb[usize::from(kind)] = Some(payload),
                _ => {}
            }
        }
    }
    let u16_attr = |p: &[u8]| -> Result<u16, i32> {
        Ok(u16::from_ne_bytes(
            p.get(..2).ok_or(EINVAL)?.try_into().map_err(|_| EINVAL)?,
        ))
    };
    if let Some(p) = tb[usize::from(TCA_MQPRIO_MODE)] {
        m.flags |= TC_MQPRIO_F_MODE;
        m.mode = u16_attr(p)?;
    }
    if let Some(p) = tb[usize::from(TCA_MQPRIO_SHAPER)] {
        m.flags |= TC_MQPRIO_F_SHAPER;
        m.shaper = u16_attr(p)?;
    }
    for (kind, flag) in [
        (TCA_MQPRIO_MIN_RATE64, TC_MQPRIO_F_MIN_RATE),
        (TCA_MQPRIO_MAX_RATE64, TC_MQPRIO_F_MAX_RATE),
    ] {
        let Some(nest) = tb[usize::from(kind)] else {
            continue;
        };
        if m.shaper != TC_MQPRIO_SHAPER_BW_RATE {
            return Err(EINVAL);
        }
        let mut i = 0usize;
        for_each_nla(nest, |k, p| {
            if k != kind || p.len() != 8 {
                return Err(EINVAL);
            }
            if i < usize::from(m.num_tc) {
                let rate = u64::from_ne_bytes(p.try_into().map_err(|_| EINVAL)?);
                if kind == TCA_MQPRIO_MIN_RATE64 {
                    m.min_rate[i] = rate;
                } else {
                    m.max_rate[i] = rate;
                }
                i += 1;
            }
            Ok(())
        })?;
        m.flags |= flag;
    }
    let mut seen = 0u32;
    for entry in entries {
        let mut index = None;
        let mut fp = None;
        for_each_nla(entry, |k, p| {
            let v = u32::from_ne_bytes(p.try_into().map_err(|_| EINVAL)?);
            match k {
                TCA_MQPRIO_TC_ENTRY_INDEX if v < 16 => index = Some(v),
                TCA_MQPRIO_TC_ENTRY_FP if matches!(v, TC_FP_EXPRESS | TC_FP_PREEMPTIBLE) => {
                    fp = Some(v)
                }
                TCA_MQPRIO_TC_ENTRY_INDEX | TCA_MQPRIO_TC_ENTRY_FP => return Err(EINVAL),
                _ => {}
            }
            Ok(())
        })?;
        let tc = index.ok_or(EINVAL)?;
        if seen & (1 << tc) != 0 {
            return Err(EINVAL);
        }
        seen |= 1 << tc;
        match fp {
            Some(TC_FP_PREEMPTIBLE) => m.preemptible_tcs |= 1 << tc,
            Some(_) => m.preemptible_tcs &= !(1 << tc),
            None => {}
        }
    }
    Ok(m)
}

/// Linux `mqprio_init` + `mqprio_enable_offload` (RTM_NEWQDISC) and
/// `mqprio_destroy` + `mqprio_disable_offload` (RTM_DELQDISC) for the root
/// `mqprio` qdisc.
fn apply_mqprio(
    msg_type: u16,
    request: &[u8],
    handle: u32,
    parent: u32,
    target: &str,
) -> Result<(), i32> {
    use crate::nic::{Mqprio, TC_MQPRIO_MODE_CHANNEL, TC_MQPRIO_MODE_DCB, TC_MQPRIO_SHAPER_DCB};
    if msg_type == RTM_DELQDISC {
        if crate::iface::mqprio(target).is_none() {
            return Err(ENOENT);
        }
        let _ = crate::nic::with_control(target, |nic| nic.setup_tc_mqprio(&mut Mqprio::default()));
        crate::iface::set_mqprio(target, None);
        return Ok(());
    }
    if parent != TC_H_ROOT {
        return Err(EOPNOTSUPP);
    }
    let options = find_attr(request, 20, TCA_OPTIONS).ok_or(EINVAL)?;
    let qdisc = parse_mqprio(options)?;
    let mut offload = qdisc;
    match qdisc.mode {
        TC_MQPRIO_MODE_DCB => {
            if qdisc.shaper != TC_MQPRIO_SHAPER_DCB {
                return Err(EINVAL);
            }
            offload.flags = 0;
            offload.min_rate = [0; 16];
            offload.max_rate = [0; 16];
        }
        TC_MQPRIO_MODE_CHANNEL => {}
        _ => return Err(EINVAL),
    }
    crate::nic::with_control(target, |nic| nic.setup_tc_mqprio(&mut offload))?;
    // Keep the qdisc's own mode/shaper/rates for the dump and the driver's
    // queue layout / `hw` (`priv->hw_offload = mqprio.qopt.hw`).
    let stored = Mqprio {
        hw: offload.hw,
        count: offload.count,
        offset: offload.offset,
        ..qdisc
    };
    crate::iface::set_mqprio(
        target,
        Some((stored, if handle != 0 { handle } else { 0x8001_0000 })),
    );
    Ok(())
}

/// `tc_modify_qdisc`, and `tc_get_qdisc` with RTM_DELQDISC. Returns the messages of
/// `qdisc_notify`, one datagram, for the listeners and for a sender with NLM_F_ECHO.
fn apply_qdisc_mutation(
    request: &[u8],
    msg_type: u16,
    authority: &MutationAuthority<'_>,
) -> Result<Vec<u8>, i32> {
    if request.len() < NLMSG_HDRLEN + 20 {
        return Err(EINVAL);
    }
    let ifindex = i32::from_ne_bytes(request[20..24].try_into().map_err(|_| EINVAL)?);
    if ifindex <= 0 {
        return Err(EINVAL);
    }
    let handle = u32::from_ne_bytes(request[24..28].try_into().map_err(|_| EINVAL)?);
    let parent = u32::from_ne_bytes(request[28..32].try_into().map_err(|_| EINVAL)?);
    let iface_name = iface_name_for_index_in(authority.net_ns_id, ifindex as u32).ok_or(ENODEV)?;
    let admin = authority.for_iface(&iface_name)?;
    let target = admin.iface_name();
    let kind = find_attr(request, 20, TCA_KIND).map(|raw| raw.strip_suffix(&[0]).unwrap_or(raw));
    // The root mqprio qdisc: its own kind, or a kind-less delete of the
    // root while it is installed.
    let is_mqprio = kind == Some(b"mqprio")
        || (msg_type == RTM_DELQDISC
            && kind.is_none()
            && parent == TC_H_ROOT
            && crate::iface::mqprio(target).is_some());
    // The software qdiscs of a device with a transmit-queue contract
    // (`mq`, `pfifo_fast`, `pfifo`, `pfifo_head_drop`, `bfifo`,
    // `noqueue`, `fq_codel`, `fq`); a kind-less
    // delete names
    // one when no offload schedule is installed.
    let dev = crate::iface::lookup_in(authority.net_ns_id, target);
    if let Some(dev) = dev.filter(|_| !is_mqprio) {
        let software = match kind {
            Some(k) => tc::software_kind(k),
            None => {
                msg_type == RTM_DELQDISC
                    && !crate::nic::with_control(target, |nic| nic.traffic_schedule()).is_ok_and(
                        |s| {
                            !s.gates.is_empty()
                                || !s.shapers.is_empty()
                                || s.launch_time_queues != 0
                                || s.preemptible_queues != 0
                        },
                    )
                    && tc::owns(&dev, parent, handle)
            }
        };
        if software {
            let nl_flags = u16::from_ne_bytes([request[6], request[7]]);
            let options = find_attr(request, 20, TCA_OPTIONS);
            let sender = authority.sender;
            return tc::modify(
                &dev, msg_type, nl_flags, handle, parent, kind, options, sender,
            );
        }
    }
    // A dump shows the qdisc of a queue below a root 100:.
    let queue = queue_from_tcmsg(parent, handle).ok();
    let queue = queue.filter(|_| parent != TC_H_ROOT);
    let place = queue.map_or(parent, |queue| 0x0100_0000 | (u32::from(queue) + 1));
    let shown = || {
        let places = [parent, place];
        tc::shown_at(
            authority.net_ns_id,
            ifindex as u32,
            places,
            &authority.sender,
        )
    };
    let before = shown();
    if is_mqprio {
        apply_mqprio(msg_type, request, handle, parent, target)?;
    } else {
        apply_schedule(msg_type, request, handle, parent, target)?;
    }
    let new = kind.filter(|_| msg_type == RTM_NEWQDISC);
    Ok(tc::told_of(&before, &shown(), new))
}

/// The qdiscs taprio, cbs and etf, which a device has in hardware.
fn apply_schedule(
    msg_type: u16,
    request: &[u8],
    handle: u32,
    parent: u32,
    target: &str,
) -> Result<(), i32> {
    let kind = find_attr(request, 20, TCA_KIND).map(|raw| raw.strip_suffix(&[0]).unwrap_or(raw));
    let mut sched = crate::nic::with_control(target, |nic| nic.traffic_schedule())?;

    if msg_type == RTM_DELQDISC {
        match kind {
            Some(b"cbs") => {
                let queue = queue_from_tcmsg(parent, handle)?;
                sched.shapers.retain(|s| s.queue != queue);
            }
            Some(b"etf") => {
                let queue = queue_from_tcmsg(parent, handle)?;
                sched.launch_time_queues &= !(1u8 << queue);
            }
            Some(b"taprio") | None => {
                if parent == TC_H_ROOT || kind == Some(b"taprio") {
                    sched = crate::nic::TrafficSchedule::default();
                } else {
                    let queue = queue_from_tcmsg(parent, handle)?;
                    sched.shapers.retain(|s| s.queue != queue);
                    sched.launch_time_queues &= !(1u8 << queue);
                }
            }
            Some(_) => return Err(EOPNOTSUPP),
        }
        return crate::nic::with_control(target, |nic| nic.schedule(sched));
    }

    let kind = kind.ok_or(EINVAL)?;
    let options = find_attr(request, 20, TCA_OPTIONS).ok_or(EINVAL)?;
    match kind {
        b"taprio" => {
            sched = parse_taprio_options(options, &sched)?;
        }
        b"cbs" => {
            let queue = queue_from_tcmsg(parent, handle)?;
            let mut parms: Option<[u8; 20]> = None;
            for_each_nla(options, |sub_kind, sub_payload| {
                if sub_kind == TCA_CBS_PARMS {
                    if sub_payload.len() < 20 {
                        return Err(EINVAL);
                    }
                    parms = Some(sub_payload[..20].try_into().map_err(|_| EINVAL)?);
                }
                Ok(())
            })?;
            let raw = parms.ok_or(EINVAL)?;
            let hicredit = i32::from_ne_bytes(raw[4..8].try_into().map_err(|_| EINVAL)?);
            let locredit = i32::from_ne_bytes(raw[8..12].try_into().map_err(|_| EINVAL)?);
            let idleslope = i32::from_ne_bytes(raw[12..16].try_into().map_err(|_| EINVAL)?);
            let sendslope = i32::from_ne_bytes(raw[16..20].try_into().map_err(|_| EINVAL)?);
            if idleslope <= 0 {
                return Err(EINVAL);
            }
            let shaper = crate::nic::Shaper {
                queue,
                idle_slope_kbps: idleslope as u32,
                send_slope_kbps: sendslope,
                high_credit: hicredit,
                low_credit: locredit,
            };
            sched.shapers.retain(|s| s.queue != queue);
            sched.shapers.push(shaper);
        }
        b"etf" => {
            let queue = queue_from_tcmsg(parent, handle)?;
            let mut parms: Option<[u8; 12]> = None;
            for_each_nla(options, |sub_kind, sub_payload| {
                if sub_kind == TCA_ETF_PARMS {
                    if sub_payload.len() < 12 {
                        return Err(EINVAL);
                    }
                    parms = Some(sub_payload[..12].try_into().map_err(|_| EINVAL)?);
                }
                Ok(())
            })?;
            let raw = parms.ok_or(EINVAL)?;
            let delta = i32::from_ne_bytes(raw[0..4].try_into().map_err(|_| EINVAL)?);
            let flags = u32::from_ne_bytes(raw[8..12].try_into().map_err(|_| EINVAL)?);
            if delta < 0
                || flags & !(TC_ETF_DEADLINE_MODE_ON | TC_ETF_OFFLOAD_ON | TC_ETF_SKIP_SOCK_CHECK)
                    != 0
            {
                return Err(EINVAL);
            }
            sched.launch_time_queues |= 1u8 << queue;
        }
        _ => return Err(EOPNOTSUPP),
    }
    crate::nic::with_control(target, |nic| nic.schedule(sched))
}

pub fn iface_name_for_index(ifindex: u32) -> Option<alloc::string::String> {
    iface_name_for_index_in(0, ifindex)
}

/// The device of `net_ns_id` with `ifindex` (`__dev_get_by_index(net, ...)`), by
/// the kernel's own name for it.
pub fn iface_name_for_index_in(net_ns_id: u64, ifindex: u32) -> Option<alloc::string::String> {
    if ifindex == crate::iface::LOOPBACK_IFINDEX {
        return Some("lo".into());
    }
    let device = crate::iface::by_index_in(net_ns_id, ifindex).map(|nic| nic.name);
    device.or_else(|| {
        let mut ring = ring_links(net_ns_id).into_iter();
        ring.find(|link| link.ifindex == ifindex)
            .map(|link| link.name)
    })
}

/// The ifindex exposed by RTM_GETLINK of the device that the kernel calls `name`.
pub fn ifindex_for_name(name: &str) -> Option<u32> {
    ifindex_for_name_in(0, name)
}

/// The ifindex of `net_ns_id`'s device that the kernel calls `name`.
pub fn ifindex_for_name_in(net_ns_id: u64, name: &str) -> Option<u32> {
    devices::number_of(net_ns_id, name)
}

/// `net_ns_id`'s device that programs call `ifname` (`__dev_get_by_name(net,
/// ...)`), by the kernel's own name for it.
fn iface_name_for_ifname_in(net_ns_id: u64, ifname: &str) -> Option<alloc::string::String> {
    let (links, _addrs) = enumerate_in(net_ns_id);
    let mut links = links.into_iter();
    links
        .find(|link| *link.ifname == *ifname)
        .map(|link| link.name)
}

fn admin_errno(error: crate::AdminError) -> i32 {
    match error {
        crate::AdminError::DeviceError(code) => code,
        crate::AdminError::AuthorityRevoked => EPERM,
        crate::AdminError::NoIface => ENODEV,
        crate::AdminError::InvalidMtu
        | crate::AdminError::InvalidMac
        | crate::AdminError::InvalidPrefix => EINVAL,
    }
}

/// `do_setlink` → `dev_set_mac_address` → `eth_prepare_mac_addr_change`
/// rejects a multicast / all-zero address with `-EADDRNOTAVAIL`; every other
/// admin failure keeps the shared mapping.
pub(crate) fn link_admin_errno(error: crate::AdminError) -> i32 {
    match error {
        crate::AdminError::InvalidMac => EADDRNOTAVAIL,
        other => admin_errno(other),
    }
}

/// The checks `rtm_to_fib_config` makes of an IPv4 route request whatever it
/// asks for: the type of service without its ECN bits, a known route type, and
/// no address bits after the prefix.
fn check_rtmsg4(request: &[u8], prefix_len: u8, msg: &mut Option<&'static str>) -> Result<(), i32> {
    /// `RTN_MAX`.
    const RTN_MAX: u8 = 11;
    if request[NLMSG_HDRLEN + 3] & 3 != 0 {
        *msg = Some("Invalid dsfield (tos): ECN bits must be 0");
        return Err(EINVAL);
    }
    if request[NLMSG_HDRLEN + 7] > RTN_MAX {
        *msg = Some("Invalid route type");
        return Err(EINVAL);
    }
    let dst = find_attr(request, 12, RTA_DST).and_then(|raw| <[u8; 4]>::try_from(raw).ok());
    let host_bits = !crate::ifaddr::prefix_to_mask(prefix_len);
    if dst.is_some_and(|dst| u32::from_be_bytes(dst) & host_bits != 0) {
        *msg = Some("Invalid prefix for given prefix length");
        return Err(EINVAL);
    }
    Ok(())
}

/// `do_setlink` on a namespace's own `lo`, in Linux's order: IFLA_ADDRESS
/// first (a loopback device has no `ndo_set_mac_address`, so
/// `dev_set_mac_address` is -EOPNOTSUPP), then IFLA_MTU (`dev_validate_mtu`:
/// `gen_lo_setup` sets no min/max MTU, so only a negative one is -EINVAL),
/// then the name `rename`, then the flags, and tells of those that changed
/// (`netif_change_flags`).
fn change_own_loopback_link(
    request: &[u8],
    net_ns_id: u64,
    authority: &MutationAuthority<'_>,
    rename: Option<&str>,
) -> Result<(), i32> {
    if let Some(mac) = find_attr(request, 16, IFLA_ADDRESS) {
        return Err(if mac.len() != 6 { EINVAL } else { EOPNOTSUPP });
    }
    if let Some(mtu) = find_attr(request, 16, IFLA_MTU) {
        let mtu = u32::from_ne_bytes(mtu.try_into().map_err(|_| EINVAL)?);
        if mtu > i32::MAX as u32 {
            return Err(EINVAL);
        }
        // Tells of it.
        crate::iface::change_namespace_loopback(net_ns_id, crate::iface::LoopbackChange::Mtu(mtu))?;
    }
    setlink_name("lo", net_ns_id, authority, rename)?;
    let asked = LinkFlags::of(&request[NLMSG_HDRLEN..]);
    crate::iface::flags::change_loopback(net_ns_id, asked).map(|_| ())
}

/// `inet_rtm_newaddr` (net/ipv4/devinet.c) and `inet6_rtm_newaddr`
/// (net/ipv6/addrconf.c): an existing address is `-EEXIST` under
/// `NLM_F_EXCL` or without `NLM_F_REPLACE`. A new address is inserted even
/// without `NLM_F_CREATE` ("userspace already relies on not having to
/// provide this").
fn validate_new_addr_flags(exists: bool, flags: u16) -> Result<(), i32> {
    if exists && (flags & NLM_F_EXCL != 0 || flags & NLM_F_REPLACE == 0) {
        Err(EEXIST)
    } else {
        Ok(())
    }
}

/// `neigh_add` (net/core/neighbour.c): a missing entry needs
/// `NLM_F_CREATE` (`-ENOENT`); an existing entry is `-EEXIST` only under
/// `NLM_F_EXCL` — without `NLM_F_REPLACE` Linux still updates it (minus
/// the override flags) and succeeds.
fn validate_new_neigh_flags(exists: bool, flags: u16) -> Result<(), i32> {
    if exists {
        if flags & NLM_F_EXCL != 0 {
            Err(EEXIST)
        } else {
            Ok(())
        }
    } else if flags & NLM_F_CREATE != 0 {
        Ok(())
    } else {
        Err(ENOENT)
    }
}

/// The `IFLA_IFNAME` of a link request, by `ifla_policy`.
fn requested_ifname(request: &[u8]) -> Result<Option<&str>, i32> {
    find_attr(request, 16, IFLA_IFNAME)
        .map(crate::iface::ifname_attr)
        .transpose()
}

/// Resolve the device an `RTM_NEWLINK` / `RTM_SETLINK` names, with the
/// errno ladder of `__rtnl_newlink` / `rtnl_setlink` (net/core/rtnetlink.c).
fn resolve_link(
    request: &[u8],
    msg_type: u16,
    flags: u16,
    net_ns_id: u64,
) -> Result<Option<alloc::string::String>, i32> {
    let ifindex = i32::from_ne_bytes(request[20..24].try_into().map_err(|_| EINVAL)?);
    let requested_name = requested_ifname(request)?;
    if msg_type == RTM_NEWLINK && ifindex < 0 {
        // "ifindex can't be negative"
        return Err(EINVAL);
    }
    let named = ifindex > 0 || requested_name.is_some();
    if !named && msg_type == RTM_SETLINK {
        return Err(EINVAL);
    }
    let found = if ifindex > 0 {
        iface_name_for_index_in(net_ns_id, ifindex as u32)
    } else {
        requested_name.and_then(|name| iface_name_for_ifname_in(net_ns_id, name))
    };
    match found {
        Some(name) => {
            if msg_type == RTM_NEWLINK {
                // `rtnl_changelink`.
                if flags & NLM_F_EXCL != 0 {
                    return Err(EEXIST);
                }
                if flags & NLM_F_REPLACE != 0 {
                    return Err(EOPNOTSUPP);
                }
            }
            Ok(Some(name))
        }
        // SETLINK, or NEWLINK without NLM_F_CREATE: the device does not exist.
        None if msg_type == RTM_SETLINK || flags & NLM_F_CREATE == 0 => Err(ENODEV),
        // NEWLINK create (`rtnl_newlink_create` with the request's kind).
        None => Ok(None),
    }
}

/// `rtnl_newlink` for a request whose device does not exist yet:
/// `IFLA_MAP` / `IFLA_PROTINFO` are -EOPNOTSUPP, an unknown kind is
/// "Unknown device type" -EOPNOTSUPP; the kind's `newlink` creates the
/// device (CAP_NET_ADMIN only: a delegated handle names an existing
/// interface) in the namespace that the request names for it
/// ([`link_ops::LinkReq::dev_net`]), then `rtnl_configure_link` applies the
/// header's flags and `IFLA_MASTER` enslaves it. The caller tells of the device,
/// unless it has a master: then it is told of here.
fn rtnl_newlink_create(
    request: &[u8],
    ops: Option<&'static link_ops::RtnlLinkOps>,
    req: &link_ops::LinkReq<'_>,
    data: Option<&[u8]>,
    authority: &MutationAuthority<'_>,
    msg: &mut Option<&'static str>,
    answers: &mut Answers,
) -> Result<alloc::string::String, i32> {
    // IFLA_PROTINFO (12), IFLA_MAP (14).
    if find_attr(request, 16, 12).is_some() || find_attr(request, 16, 14).is_some() {
        return Err(EOPNOTSUPP);
    }
    const ERANGE: i32 = 34;
    let number = |attr: u16| -> Result<Option<u32>, i32> {
        let Some(raw) = find_attr(request, 16, attr) else {
            return Ok(None);
        };
        let raw: [u8; 4] = raw.get(..4).ok_or(ERANGE)?.try_into().map_err(|_| ERANGE)?;
        Ok(Some(u32::from_ne_bytes(raw)))
    };
    let master = number(IFLA_MASTER)?;
    let group = number(IFLA_GROUP)?;
    let Some(ops) = ops else {
        *msg = Some("Unknown device type");
        return Err(EOPNOTSUPP);
    };
    if !authority.net_admin {
        return Err(EPERM);
    }
    // `rtnl_create_link`.
    let af_spec = find_attr(request, 16, IFLA_AF_SPEC).unwrap_or(&[]);
    af_spec::validate(req.dev_net(), None, af_spec)?;
    let _ = link_ops::take_extack();
    let _setup = crate::iface::flags::Setup::begin();
    let name = (ops.newlink)(req, data).inspect_err(|_| {
        *msg = link_ops::take_extack();
    })?;
    // `rtnl_create_link`.
    let _ = crate::iface::with_features(&name, |dev| {
        if req.ifname.is_some() {
            dev.name_assign_type = crate::iface::NET_NAME_USER;
        }
        dev.netdev_group = group.unwrap_or(dev.netdev_group);
    });
    let asked = LinkFlags::of(&request[NLMSG_HDRLEN..]);
    // `rtnl_configure_link` with the port and the header of the request.
    let is_own = req.dev_net() == authority.net_ns_id;
    let configured = configure_link(&name, asked, &mut |net_ns_id, name| {
        if !authority.sender.report {
            return rtmsg_ifinfo(net_ns_id, name, RTM_NEWLINK);
        }
        crate::iface::flags::told(name);
        let Some(link) = link_change_message(net_ns_id, name, RTM_NEWLINK, u32::MAX) else {
            return;
        };
        // A sender hears by an answer what is of its own namespace.
        let mut unheard = Answers::default();
        let answers = if is_own { &mut *answers } else { &mut unheard };
        authority.sender.notify_link(net_ns_id, link, answers);
    });
    if let Err(e) = configured {
        if let Some(dellink) = ops.dellink {
            let _ = dellink(&name);
        }
        return Err(e);
    }
    if let Some(master) = master {
        // `rtnl_configure_link` has told of the device before it gets a master, which
        // is a change of its own. One of the device's own namespace.
        if let Err(e) = do_set_master(req.dev_net(), &name, master) {
            *msg = link_ops::take_extack();
            if let Some(dellink) = ops.dellink {
                let _ = dellink(&name);
            }
            return Err(e);
        }
    }
    Ok(name)
}

/// IFLA_GROUP (`dev_set_group`), and whether the request has one.
fn set_group(request: &[u8], name: &str) -> Result<bool, i32> {
    let Some(raw) = find_attr(request, 16, IFLA_GROUP) else {
        return Ok(false);
    };
    let group: [u8; 4] = raw.get(..4).ok_or(EINVAL)?.try_into().map_err(|_| EINVAL)?;
    crate::iface::with_features(name, |dev| dev.netdev_group = u32::from_ne_bytes(group))?;
    Ok(true)
}

/// The `status` of `do_setlink`: with DO_SETLINK_NOTIFY its end, also one with an
/// error, is `netif_state_change` for what has no event of its own.
struct SetlinkStatus<'a> {
    name: &'a str,
    notify: bool,
}

impl<'a> SetlinkStatus<'a> {
    fn of(name: &'a str) -> Self {
        Self {
            name,
            notify: false,
        }
    }
}

impl Drop for SetlinkStatus<'_> {
    fn drop(&mut self) {
        if self.notify {
            crate::iface::netdev_state_change(self.name);
        }
    }
}

/// `do_set_master`: a device that has another master leaves it first
/// (`ndo_del_slave`); then the new one takes it (`ndo_add_slave`). Index 0 is
/// `nomaster`. -EINVAL for a master that does not exist, -EOPNOTSUPP for a
/// device that takes no slaves, both after the old master let go.
#[inline(never)]
fn do_set_master(net_ns_id: u64, name: &str, master: u32) -> Result<(), i32> {
    let _rtnl = crate::rtnl::rtnl_lock();
    let dev = crate::iface::lookup(name).ok_or(ENODEV)?;
    if let Some(upper) = crate::netdev_adj::netdev_master_upper_dev_get(dev.uid) {
        if crate::iface::lookup_uid(upper).is_some_and(|upper| upper.ifindex == master) {
            return Ok(());
        }
        if let Some(bond) = crate::bonding::bond_of_slave(name) {
            crate::bonding::release_slave(&bond, name)?;
        } else if let Some(bridge) = crate::bridge::bridge_of_port(name) {
            crate::bridge::remove_port(&bridge, name)?;
        } else {
            return Err(EOPNOTSUPP);
        }
    }
    if master == 0 {
        return Ok(());
    }
    let upper = iface_name_for_index_in(net_ns_id, master).ok_or(EINVAL)?;
    if crate::bonding::is_bond_master(&upper) {
        crate::bonding::enslave(&upper, name)
    } else if crate::bridge::is_bridge_master(&upper) {
        crate::bridge::add_port(&upper, name)
    } else {
        link_ops::set_extack("master device is not a bond or bridge");
        Err(EOPNOTSUPP)
    }
}

/// `rtnl_configure_link`: the flags that the request for the new device `name`
/// asks for. Listeners hear of the device before its notifiers do.
pub(crate) fn rtnl_configure_link(name: &str, asked: LinkFlags) -> Result<(), i32> {
    configure_link(name, asked, &mut |net_ns_id, name| {
        rtmsg_ifinfo(net_ns_id, name, RTM_NEWLINK);
    })
}

/// [`rtnl_configure_link`], where `tell` sends the message about the new device.
fn configure_link(
    name: &str,
    asked: LinkFlags,
    tell: &mut dyn FnMut(u64, &str),
) -> Result<(), i32> {
    let admin = crate::stack::kernel_admin(name).ok_or(ENODEV)?;
    crate::iface::flags::configure(&admin, asked, tell).map_err(admin_errno)
}

/// `IFLA_NEW_IFINDEX`, a positive `s32` (`ERANGE`).
fn requested_new_ifindex(request: &[u8]) -> Result<Option<u32>, i32> {
    const ERANGE: i32 = 34;
    let Some(raw) = find_attr(request, 16, IFLA_NEW_IFINDEX) else {
        return Ok(None);
    };
    let raw = raw.get(..4).and_then(|raw| raw.try_into().ok());
    let index = raw.map(i32::from_ne_bytes).filter(|index| *index >= 1);
    index.map(|index| Some(index as u32)).ok_or(ERANGE)
}

/// `do_setlink` with a namespace for device `name` →
/// `__dev_change_net_namespace`: it leaves its master, loses its addresses,
/// routes and neighbours, and is a removed device to the namespace it was in
/// and a new one to `net_ns_id`. If a device there has its name, it takes `pat`
/// (`IFLA_IFNAME`). Its number there is `new_ifindex` (`IFLA_NEW_IFINDEX`), else
/// its own if that is free, else a new one.
#[inline(never)]
fn setlink_net(
    name: &str,
    net_ns_id: u64,
    authority: &MutationAuthority<'_>,
    pat: Option<&str>,
    new_ifindex: Option<u32>,
    events: &mut Vec<(u32, Vec<u8>)>,
) -> Result<(), i32> {
    const EBUSY: i32 = 16;
    if !authority.net_admin {
        return Err(EPERM);
    }
    let _rtnl = crate::rtnl::rtnl_lock();
    crate::iface::lookup_in(authority.net_ns_id, name).ok_or(ENODEV)?;
    // `dev->netns_immutable` (`br_dev_setup`, `bond_setup`, and cfg80211,
    // whose devices move with their wiphy only).
    if crate::bonding::is_bond_master(name)
        || crate::bridge::is_bridge_master(name)
        || crate::iface::is_wireless(name)
    {
        link_ops::set_extack("The interface netns is immutable");
        return Err(EINVAL);
    }
    crate::iface::check_room(net_ns_id)?;
    let gone = link_message(authority.net_ns_id, name, RTM_DELLINK);
    change_net_namespace(name, net_ns_id, pat, new_ifindex).inspect_err(|errno| {
        if *errno == EEXIST && pat.is_none() {
            link_ops::set_extack("An interface with the same name exists in the target netns");
        } else if *errno == EBUSY && new_ifindex.is_some() {
            link_ops::set_extack("The ifindex is not available in the target netns");
        }
    })?;
    // `rtmsg_ifinfo_newnet`: the old namespace learns where the device went and
    // what its number is there.
    let there = crate::iface::ifindex_of(name).ok_or(ENODEV)?;
    if let Some((group, mut message)) = gone {
        let id = nsid::peernet2id_alloc(authority.net_ns_id, net_ns_id);
        append_attr(&mut message, IFLA_NEW_NETNSID, &id.to_ne_bytes());
        append_attr(&mut message, IFLA_NEW_IFINDEX, &there.to_ne_bytes());
        events.push((group, message));
    }
    rtmsg_ifinfo(net_ns_id, name, RTM_NEWLINK);
    Ok(())
}

/// `do_setlink` with a name for a device that it found by index →
/// `dev_change_name`. `ifname` is `None` for any other request.
#[inline(never)]
fn setlink_name(
    name: &str,
    net_ns_id: u64,
    authority: &MutationAuthority<'_>,
    ifname: Option<&str>,
) -> Result<(), i32> {
    let now = crate::iface::ifname_in(net_ns_id, name);
    match ifname.filter(|ifname| *now != **ifname) {
        None => Ok(()),
        // A handle for one device has no say in the names of its namespace.
        Some(_) if !authority.net_admin => Err(EPERM),
        Some(ifname) => crate::iface::dev_change_name(net_ns_id, name, ifname),
    }
}

/// Device `name`, closed and without its master, addresses, routes and
/// neighbours, in namespace `net_ns_id` (`__dev_change_net_namespace`). Nothing
/// happens to one that finds no name or number there.
fn change_net_namespace(
    name: &str,
    net_ns_id: u64,
    pat: Option<&str>,
    new_ifindex: Option<u32>,
) -> Result<(), i32> {
    crate::iface::check_move(net_ns_id, name, pat, new_ifindex)?;
    if let Some(bond) = crate::bonding::bond_of_slave(name) {
        crate::bonding::release_slave(&bond, name)?;
    }
    crate::iface::forget_configuration(name);
    // `inetdev_init` in the new namespace.
    narf_lib::sysctl::ipv4::init_device_conf(net_ns_id, name);
    crate::iface::set_iface_ipv4_fields(name, [0; 4], [0; 4]);
    crate::iface::dev_change_net_namespace_as(name, net_ns_id, pat, new_ifindex)
}

/// Run `f`, whose failure may have an extended-ACK text for `msg`.
fn with_extack<R>(
    msg: &mut Option<&'static str>,
    f: impl FnOnce() -> Result<R, i32>,
) -> Result<R, i32> {
    let _ = link_ops::take_extack();
    f().inspect_err(|_| *msg = link_ops::take_extack())
}

/// `rtnl_dellink`: the device by index, else by `IFLA_IFNAME`; its kind's
/// `dellink` (`rtnl_delete_link`: -EOPNOTSUPP for a device of no kind).
fn rtnl_dellink(
    request: &[u8],
    authority: &MutationAuthority<'_>,
    msg: &mut Option<&'static str>,
    answers: &mut Answers,
) -> Result<(), i32> {
    if request.len() < NLMSG_HDRLEN + 16 {
        return Err(EINVAL);
    }
    // `nlmsg_parse_deprecated(.., ifla_policy, ..)` is the first step.
    let requested_name = requested_ifname(request)?;
    requested_new_ifindex(request)?;
    let target = with_extack(msg, || {
        let attrs = &request[NLMSG_HDRLEN + 16..];
        link_ops::target_net(authority.nets, authority.net_ns_id, attrs)
    })?;
    let own = authority.net_ns_id;
    // The sender administers the namespace that it names.
    let there = target.as_ref().map(|(net, _)| MutationAuthority {
        delegated: None,
        net_admin: true,
        net_ns_id: net.net_ns_id,
        nets: authority.nets,
        sender: authority.sender,
    });
    let authority = there.as_ref().unwrap_or(authority);
    let ifindex = i32::from_ne_bytes(request[20..24].try_into().map_err(|_| EINVAL)?);
    let net_ns_id = authority.net_ns_id;
    let dev = if ifindex > 0 {
        iface_name_for_index_in(net_ns_id, ifindex as u32)
    } else {
        requested_name.and_then(|name| iface_name_for_ifname_in(net_ns_id, name))
    };
    match dev {
        Some(dev) => {
            authority.for_iface(&dev)?;
            let dellink = link_ops::ops_of(&dev)
                .and_then(|ops| ops.dellink)
                .ok_or(EOPNOTSUPP)?;
            if !authority.sender.report {
                return dellink(&dev);
            }
            // `unregister_netdevice_many_notify` tells of it.
            *DELETION.lock() = Some(Deletion {
                name: dev.clone(),
                sender: authority.sender,
                answers: Answers {
                    messages: Vec::new(),
                    bytes: answers.bytes,
                },
            });
            let done = dellink(&dev);
            let deletion = DELETION.lock().take();
            // A sender hears by an answer what is of its own namespace.
            if let Some(deletion) = deletion.filter(|_| net_ns_id == own) {
                answers.bytes = deletion.answers.bytes;
                answers.messages.extend(deletion.answers.messages);
            }
            done
        }
        None if ifindex > 0 || requested_name.is_some() => Err(ENODEV),
        None => match find_attr(request, 16, IFLA_GROUP) {
            Some(raw) => {
                let group = u32::from_ne_bytes(raw.get(..4).ok_or(EINVAL)?.try_into().unwrap());
                rtnl_group_dellink(net_ns_id, group, authority)
            }
            None => Err(EINVAL),
        },
    }
}

/// `rtnl_group_dellink`: every device of `group` in the namespace goes
/// through its kind's `dellink`. Group 0 (`INIT_NETDEV_GROUP`) is -EPERM; a
/// member of no kind, or of one without `dellink`, -EOPNOTSUPP before any
/// is deleted; no member -ENODEV.
fn rtnl_group_dellink(
    net_ns_id: u64,
    group: u32,
    authority: &MutationAuthority<'_>,
) -> Result<(), i32> {
    if group == 0 {
        return Err(EPERM);
    }
    let members: Vec<alloc::string::String> = crate::iface::snapshot_all_in(net_ns_id)
        .into_iter()
        .filter(|d| d.netdev_group == group)
        .map(|d| d.name)
        .collect();
    if members.is_empty() {
        return Err(ENODEV);
    }
    let mut kill = Vec::with_capacity(members.len());
    for dev in members {
        let dellink = link_ops::ops_of(&dev)
            .and_then(|ops| ops.dellink)
            .ok_or(EOPNOTSUPP)?;
        authority.for_iface(&dev)?;
        kill.push((dev, dellink));
    }
    // `ops->dellink(dev, &list_kill)` for each, then
    // `unregister_netdevice_many`; a device an earlier one took with it
    // (stacked on it) is already gone.
    for (dev, dellink) in kill {
        if crate::iface::lookup_in(net_ns_id, &dev).is_some() {
            let _ = dellink(&dev);
        }
    }
    Ok(())
}

/// Who may change interface `iface` with this request. Linux
/// `rtnetlink_rcv_msg` refuses every non-GET request with -EPERM unless the
/// sender is `netlink_net_capable(skb, CAP_NET_ADMIN)` in the socket's network
/// namespace, and then lets it change any device of that namespace. NARF also
/// honours a delegated per-interface handle (a stack daemon's grant), which
/// covers exactly its one interface.
struct MutationAuthority<'a> {
    delegated: Option<&'a crate::AdminHandle>,
    net_admin: bool,
    net_ns_id: u64,
    nets: Option<&'a dyn link_ops::LinkNets>,
    sender: Sender,
}

/// Whose request makes a change (`struct nl_info`).
#[derive(Clone, Copy, Debug, Default)]
struct Sender {
    portid: u32,
    seq: u32,
    /// NLM_F_ECHO (`nlmsg_report`): it is told by an answer, and not as a listener too.
    report: bool,
    /// How many bytes of answers its queue takes at most.
    room: usize,
}

/// The messages for a sender with NLM_F_ECHO.
#[derive(Debug, Default)]
struct Answers {
    messages: Vec<Vec<u8>>,
    bytes: usize,
}

impl Sender {
    fn stamp(&self, message: &mut [u8]) {
        message[8..12].copy_from_slice(&self.seq.to_ne_bytes());
        message[12..16].copy_from_slice(&self.portid.to_ne_bytes());
    }

    /// `nlmsg_notify`: tell the listeners, and with NLM_F_ECHO the sender by an answer
    /// in place of that.
    fn notify(&self, net_ns_id: u64, group_mask: u32, mut message: Vec<u8>, answers: &mut Answers) {
        self.stamp(&mut message);
        if !self.report {
            multicast(net_ns_id, group_mask, &message);
            return;
        }
        let sink = *ROUTE_REPORT_SINK.lock();
        match sink {
            Some(sink) => sink(net_ns_id, group_mask, &message, self.portid),
            None => multicast(net_ns_id, group_mask, &message),
        }
        // More than its queue takes would be lost. The first that is too much is there,
        // for the queue to say so.
        if answers.bytes <= self.room {
            answers.bytes += message.len();
            answers.messages.push(message);
        }
    }

    /// [`Self::notify`] for the message about a device that it made or deleted, which
    /// names it only if it is to be told (`rtmsg_ifinfo_build_skb`).
    fn notify_link(&self, net_ns_id: u64, link: (u32, Vec<u8>), answers: &mut Answers) {
        let (group_mask, message) = link;
        if self.report {
            self.notify(net_ns_id, group_mask, message, answers);
        } else {
            multicast(net_ns_id, group_mask, &message);
        }
    }
}

/// The device that a request with NLM_F_ECHO deletes, under the RTNL
/// (`rtnl_delete_link`): [`GoneLink::tell_gone`] tells the sender too.
#[derive(Debug)]
struct Deletion {
    name: alloc::string::String,
    sender: Sender,
    answers: Answers,
}

static DELETION: narf_lib::sync::IrqSafeSpinLock<Option<Deletion>> =
    narf_lib::sync::IrqSafeSpinLock::new(None);

/// Whether the message about a change has the port and the sequence number of whoever
/// asked for it. Those about neighbours and IPv6 addresses have none
/// (`__neigh_notify`, `inet6_ifa_notify`), and links see to it themselves.
fn names_sender(message: &[u8]) -> bool {
    match parse_hdr(message).map(|hdr| hdr.msg_type) {
        Some(RTM_NEWROUTE | RTM_DELROUTE | RTM_NEWRULE | RTM_DELRULE) => true,
        Some(RTM_NEWNSID | RTM_DELNSID) => true,
        Some(RTM_NEWADDR | RTM_DELADDR) => message.get(NLMSG_HDRLEN) == Some(&AF_INET),
        _ => false,
    }
}

/// Whether the sender with port `portid` of `request` got the notification `message` by
/// an answer, and does not hear it as a listener (`nlmsg_notify`).
pub fn is_echoed(request: &[u8], message: &[u8], portid: u32) -> bool {
    let echo = parse_hdr(request).is_some_and(|hdr| hdr.flags & NLM_F_ECHO != 0);
    echo && portid != 0 && message.get(12..16) == Some(&portid.to_ne_bytes()[..])
}

impl MutationAuthority<'_> {
    fn any(&self) -> bool {
        self.delegated.is_some() || self.net_admin
    }

    /// `Some(namespace)` when `iface` is the sender's namespace's own `lo`
    /// rather than the initial namespace's. Only CAP_NET_ADMIN over that
    /// namespace changes it; no delegated interface handle names it.
    fn own_loopback(&self, iface: &str) -> Result<Option<u64>, i32> {
        if self.net_ns_id == 0
            || iface != "lo"
            || crate::iface::namespace_loopback(self.net_ns_id).is_none()
        {
            return Ok(None);
        }
        if self.net_admin {
            Ok(Some(self.net_ns_id))
        } else {
            Err(EPERM)
        }
    }

    /// The handle that changes `iface`, or the errno refusing it.
    fn for_iface(&self, iface: &str) -> Result<crate::AdminHandle, i32> {
        if let Some(admin) = self.delegated {
            if admin.iface_name() == iface {
                return Ok(admin.clone());
            }
        }
        if self.net_admin {
            // A CAP_NET_ADMIN sender reaches only its own namespace's devices
            // (`__dev_get_by_index(sock_net(skb->sk), ...)` -> -ENODEV).
            if iface != "lo" && crate::iface::lookup_in(self.net_ns_id, iface).is_none() {
                return Err(ENODEV);
            }
            // The kernel handle for "lo" is the initial namespace's device. A
            // namespace with its own `lo` must never reach it through the
            // shared name; its address and link changes go through
            // `own_loopback` instead.
            // LINUX-GAP: routes, neighbours and qdiscs on a namespace's own
            // `lo` are refused rather than kept in that namespace.
            if iface == "lo"
                && self.net_ns_id != 0
                && crate::iface::namespace_loopback(self.net_ns_id).is_some()
            {
                return Err(EOPNOTSUPP);
            }
            return crate::stack::kernel_admin(iface).ok_or(ENODEV);
        }
        Err(EPERM)
    }
}

/// The most addresses, routes, rules and next hop objects together that a network
/// namespace other than the initial one has. Linux has no number, only the memory
/// cgroup of the task that adds one, to which each is charged here too
/// ([`crate::obj_memory`]). The number is for how long the lists of addresses, rules
/// and objects can get: they are looked through with interrupts off, and memory is no
/// measure of that time.
const MAX_CONFIGURED: usize = 65_536;

/// Whether namespace `net_ns_id` may have one address, route or rule more
/// (`ENOBUFS`, what `fib_create_info` and `inet_alloc_ifa` say without memory).
fn check_room(net_ns_id: u64) -> Result<(), i32> {
    const ENOBUFS: i32 = 105;
    match room_in(net_ns_id) {
        0 => Err(ENOBUFS),
        _ => Ok(()),
    }
}

/// How many more addresses, routes, rules and next hop objects namespace
/// `net_ns_id` may have.
#[inline(never)]
fn room_in(net_ns_id: u64) -> usize {
    if net_ns_id == 0 {
        return usize::MAX;
    }
    let devs = crate::iface::names_in(net_ns_id);
    let held = crate::route::held_in(net_ns_id)
        + crate::ipv6::route::held_in(net_ns_id)
        + crate::ipv6::addrs::held_in(net_ns_id)
        + crate::nexthop::held_in(net_ns_id)
        + crate::iface::loopback_addrs_in(net_ns_id)
        + crate::ifaddr::held_by(devs.iter().map(|name| name.as_str()));
    MAX_CONFIGURED.saturating_sub(held)
}

/// Apply one rtnetlink change. On failure `msg` may hold the extended-ACK
/// text the Linux handler sets for that error (`NL_SET_ERR_MSG`); most Linux
/// failures set none, and neither does this.
fn apply_mutation(
    request: &[u8],
    authority: &MutationAuthority<'_>,
    msg: &mut Option<&'static str>,
    events: &mut Vec<(u32, Vec<u8>)>,
    answers: &mut Answers,
) -> Result<(), i32> {
    let hdr = parse_hdr(request).ok_or(EINVAL)?;
    if !authority.any() {
        return Err(EPERM);
    }
    // `rtnetlink_rcv_msg`: the device that this request looks up stays where it
    // is until the request is done ([`setlink_net`]).
    let _rtnl = matches!(
        hdr.msg_type,
        RTM_DELLINK | RTM_NEWADDR | RTM_DELADDR | RTM_NEWROUTE
    )
    .then(crate::rtnl::rtnl_lock);
    if matches!(hdr.msg_type, RTM_NEWADDR | RTM_NEWROUTE | RTM_NEWRULE) {
        check_room(authority.net_ns_id)?;
    }
    match hdr.msg_type {
        // `rtnetlink_init` registers both for PF_BRIDGE too: `bridge link set`
        // and `bridge vlan del` name a port, and the latter deletes no device.
        RTM_SETLINK | RTM_DELLINK if request[NLMSG_HDRLEN] == dump::AF_BRIDGE => {
            if !authority.net_admin {
                return Err(EPERM);
            }
            bridge::change(request, hdr.msg_type, authority.net_ns_id, msg)
        }
        RTM_NEWLINK | RTM_SETLINK => {
            if request.len() < NLMSG_HDRLEN + 16 {
                return Err(EINVAL);
            }
            // `nlmsg_parse_deprecated(.., ifla_policy, ..)` is the first step.
            // An empty one is none (`ifname[0]`).
            let ifname = requested_ifname(request)?.filter(|name| !name.is_empty());
            let new_ifindex = requested_new_ifindex(request)?;
            // `rtnl_newlink`: IFLA_LINKINFO's kind, its IFLA_INFO_DATA policy
            // and `validate` run before the device is looked up.
            let info = match find_attr(request, 16, link_ops::IFLA_LINKINFO) {
                Some(raw) if hdr.msg_type == RTM_NEWLINK => link_ops::parse_linkinfo(raw)?,
                _ => link_ops::LinkInfoReq::default(),
            };
            let info_data = info.data;
            let ops = info.kind.and_then(link_ops::rtnl_link_ops_get);
            let mut req = link_ops::LinkReq {
                ifname,
                link: find_attr(request, 16, link_ops::IFLA_LINK)
                    .and_then(|raw| <[u8; 4]>::try_from(raw.get(..4)?).ok())
                    .map(u32::from_ne_bytes),
                address: find_attr(request, 16, IFLA_ADDRESS)
                    .and_then(|raw| <[u8; 6]>::try_from(raw).ok()),
                net_ns_id: authority.net_ns_id,
                link_net: None,
                nets: authority.nets,
                target_ns: None,
                target_by_id: find_attr(request, 16, link_ops::IFLA_NET_NS_PID).is_none()
                    && find_attr(request, 16, link_ops::IFLA_NET_NS_FD).is_none(),
                address_raw: find_attr(request, 16, IFLA_ADDRESS),
                mtu: find_attr(request, 16, IFLA_MTU)
                    .and_then(|raw| <[u8; 4]>::try_from(raw.get(..4)?).ok())
                    .map(u32::from_ne_bytes),
                // Negative indexes are refused by `resolve_link` below.
                ifindex: request[20..24]
                    .try_into()
                    .map(i32::from_ne_bytes)
                    .map_or(0, |i| i.max(0) as u32),
            };
            if let Some(ops) = ops {
                let _ = link_ops::take_extack();
                (ops.validate)(&req, info_data).inspect_err(|_| {
                    *msg = link_ops::take_extack();
                })?;
            }
            // The other namespace the request names for the device, and the one of
            // the device's link; both are held until the request is done.
            let (target, link_net) = with_extack(msg, || {
                let own = authority.net_ns_id;
                let attrs = &request[NLMSG_HDRLEN + 16..];
                let net = link_ops::requested_net(authority.nets, own, attrs)?;
                let to = net.as_ref().map_or(own, |net| net.net_ns_id);
                let link_net = match hdr.msg_type {
                    RTM_NEWLINK => link_ops::requested_link_net(authority.nets, to, attrs)?,
                    _ => None,
                };
                Ok((net.filter(|net| net.net_ns_id != own), link_net))
            })?;
            let target_ns = target.as_ref().map(|net| net.net_ns_id);
            req.target_ns = target_ns;
            if let Some(link_net) = &link_net {
                req.link_net = Some(link_net.net_ns_id);
                req.net_ns_id = link_net.net_ns_id;
                req.target_ns = Some(target_ns.unwrap_or(authority.net_ns_id));
            }
            // `__rtnl_newlink`: "When creating, lookup for existing device in
            // target net namespace".
            const CREATE_ONLY: u16 = NLM_F_CREATE | NLM_F_EXCL;
            let device_ns = target_ns
                .filter(|_| hdr.msg_type == RTM_NEWLINK && hdr.flags & CREATE_ONLY == CREATE_ONLY)
                .unwrap_or(authority.net_ns_id);
            let Some(iface_name) = resolve_link(request, hdr.msg_type, hdr.flags, device_ns)?
            else {
                return rtnl_newlink_create(request, ops, &req, info_data, authority, msg, answers)
                    .map(|_| ());
            };
            if target_ns.is_some() && iface_name == "lo" {
                *msg = Some("The interface netns is immutable");
                return Err(EINVAL);
            }
            // "Interface selected by interface index but interface name provided
            // implies that a name change has been requested."
            let rename = ifname.filter(|_| req.ifindex > 0);
            // `validate_linkmsg`.
            let af_spec = find_attr(request, 16, IFLA_AF_SPEC).unwrap_or(&[]);
            af_spec::validate(authority.net_ns_id, Some(&iface_name), af_spec)?;
            if let Some(net_ns_id) = authority.own_loopback(&iface_name)? {
                change_own_loopback_link(request, net_ns_id, authority, rename)?;
                let mut notify = false;
                let done = af_spec::set(net_ns_id, "lo", af_spec, &mut notify, msg);
                if notify && crate::iface::namespace_loopback(net_ns_id).is_some_and(|lo| lo.up) {
                    rtmsg_ifinfo_change(net_ns_id, "lo", 0);
                }
                done?;
                return Ok(());
            }
            let mut admin = authority.for_iface(&iface_name)?;
            let mut status = SetlinkStatus::of(&iface_name);
            // `rtnl_changelink`: IFLA_INFO_DATA goes to the device's own kind.
            if let Some(data) = info_data {
                let changelink = ops
                    .filter(|ops| (ops.owns)(&iface_name))
                    .and_then(|ops| ops.changelink)
                    .ok_or(EOPNOTSUPP)?;
                crate::ipvlan::may_change(&iface_name, authority.nets, authority.net_ns_id)?;
                let _ = link_ops::take_extack();
                changelink(&iface_name, Some(data)).inspect_err(|_| {
                    *msg = link_ops::take_extack();
                })?;
                status.notify = true;
            }
            // IFLA_INFO_SLAVE_DATA to the kind of its master.
            if let Some(data) = info.slave_data {
                if !authority.net_admin {
                    return Err(EPERM);
                }
                let _ = link_ops::take_extack();
                link_ops::slave_changelink(&iface_name, data).inspect_err(|_| {
                    *msg = link_ops::take_extack();
                })?;
                status.notify = true;
            }
            // `do_setlink`: the move comes first, and the rest changes the device
            // where it is; address, MTU, group, name, flags, master, queue length, XDP.
            // Each change tells of itself.
            if let Some(net_ns_id) = target_ns {
                with_extack(msg, || {
                    setlink_net(
                        &iface_name,
                        net_ns_id,
                        authority,
                        ifname,
                        new_ifindex,
                        events,
                    )
                })?;
                admin = crate::stack::kernel_admin(&iface_name).ok_or(ENODEV)?;
            }
            let device_ns = target_ns.unwrap_or(authority.net_ns_id);
            if let Some(mac) = find_attr(request, 16, IFLA_ADDRESS) {
                if mac.len() != 6 {
                    return Err(EINVAL);
                }
                admin
                    .set_mac(mac.try_into().map_err(|_| EINVAL)?)
                    .map_err(link_admin_errno)?;
            }
            if let Some(mtu) = find_attr(request, 16, IFLA_MTU) {
                if mtu.len() != 4 {
                    return Err(EINVAL);
                }
                admin
                    .set_mtu(u32::from_ne_bytes(mtu.try_into().map_err(|_| EINVAL)?))
                    .map_err(admin_errno)?;
            }
            status.notify |= set_group(request, admin.iface_name())?;
            setlink_name(&iface_name, device_ns, authority, rename)?;
            if let Some(alias) = find_attr(request, 16, IFLA_IFALIAS) {
                crate::iface::attrs::set_link_alias(&iface_name, alias)?;
                status.notify = true;
            }
            let asked = LinkFlags::of(&request[NLMSG_HDRLEN..]);
            crate::iface::flags::change(&admin, asked).map_err(admin_errno)?;
            // After the flags, so one request can take a device down and enslave it.
            if let Some(raw) = find_attr(request, 16, IFLA_MASTER) {
                if !authority.net_admin {
                    return Err(EPERM);
                }
                let master: [u8; 4] = raw.get(..4).ok_or(EINVAL)?.try_into().unwrap();
                let master = u32::from_ne_bytes(master);
                with_extack(msg, || do_set_master(device_ns, &iface_name, master))?;
            }
            // `do_setlink` → `netif_change_carrier` (`NLA_U8`).
            if let Some(carrier) = find_attr(request, 16, IFLA_CARRIER) {
                const ERANGE: i32 = 34;
                let carrier = *carrier.first().ok_or(ERANGE)? != 0;
                crate::iface::dev_change_carrier(admin.iface_name(), carrier)?;
            }
            // `do_setlink` → `netif_change_tx_queue_len` (`NLA_U32`).
            if let Some(len) = find_attr(request, 16, IFLA_TXQLEN) {
                let len: [u8; 4] = len.get(..4).ok_or(EINVAL)?.try_into().map_err(|_| EINVAL)?;
                crate::iface::change_tx_queue_len(admin.iface_name(), u32::from_ne_bytes(len))?;
            }
            let name = admin.iface_name();
            af_spec::set(device_ns, name, af_spec, &mut status.notify, msg)?;
            // `do_set_proto_down`.
            if let Some(down) = find_attr(request, 16, IFLA_PROTO_DOWN) {
                let down = *down.first().ok_or(EINVAL)? != 0;
                crate::iface::attrs::change_proto_down(&iface_name, down).inspect_err(|errno| {
                    if *errno == EOPNOTSUPP {
                        *msg = Some("Protodown not supported by device");
                    }
                })?;
                status.notify = true;
            }
            if let Some(xdp) = find_attr(request, 16, IFLA_XDP) {
                setlink_xdp(admin.iface_name(), xdp)?;
                status.notify = true;
            }
            Ok(())
        }
        RTM_NEWNSID => {
            if !authority.net_admin {
                return Err(EPERM);
            }
            let event = nsid::newid(request, authority.net_ns_id, authority.nets, msg)?;
            events.push(event);
            Ok(())
        }
        RTM_NEWADDR | RTM_DELADDR => {
            if request.len() < NLMSG_HDRLEN + 8 {
                return Err(EINVAL);
            }
            let family = request[NLMSG_HDRLEN];
            let prefix_len = request[NLMSG_HDRLEN + 1];
            // Address handlers are registered for PF_INET / PF_INET6 only;
            // `rtnetlink_rcv_msg` answers any other family -EOPNOTSUPP
            // before a handler (and its device lookup) runs.
            if !matches!(family, AF_INET | AF_INET6) {
                return Err(EOPNOTSUPP);
            }
            let ifindex = u32::from_ne_bytes(request[20..24].try_into().map_err(|_| EINVAL)?);
            let local = find_attr(request, 8, IFA_LOCAL);
            let address = find_attr(request, 8, IFA_ADDRESS);
            if family == AF_INET {
                if hdr.msg_type == RTM_NEWADDR {
                    // `inet_rtm_newaddr` -> `inet_validate_rtm`: the prefix
                    // and IFA_LOCAL are checked before the device is looked up.
                    if prefix_len > 32 {
                        *msg = Some("ipv4: Invalid prefix length");
                        return Err(EINVAL);
                    }
                    let Some(local) = local else {
                        *msg = Some("ipv4: Local address is not supplied");
                        return Err(EINVAL);
                    };
                    let addr: [u8; 4] = local
                        .get(..4)
                        .ok_or(EINVAL)?
                        .try_into()
                        .map_err(|_| EINVAL)?;
                    // `if (!nla_get_in_addr(tb[IFA_LOCAL])) return 0;`
                    if addr == [0; 4] {
                        return Ok(());
                    }
                    // `inet_rtm_to_ifa`.
                    let Some(iface_name) = iface_name_for_index_in(authority.net_ns_id, ifindex)
                    else {
                        *msg = Some("ipv4: Device not found");
                        return Err(ENODEV);
                    };
                    // `inet_rtm_to_ifa`: `ifa_flags` from the header, replaced
                    // by the full 32-bit IFA_FLAGS attribute when present.
                    let ifa_flags = find_attr(request, 8, IFA_FLAGS)
                        .and_then(|v| <[u8; 4]>::try_from(v.get(..4)?).ok())
                        .map_or(u32::from(request[NLMSG_HDRLEN + 2]), u32::from_ne_bytes);
                    // IFA_ADDRESS is IFA_LOCAL where it is not given.
                    let peer: [u8; 4] = match address {
                        Some(raw) => raw
                            .get(..4)
                            .and_then(|raw| raw.try_into().ok())
                            .ok_or(EINVAL)?,
                        None => addr,
                    };
                    if let Some(net_ns_id) = authority.own_loopback(&iface_name)? {
                        let exists = crate::iface::namespace_loopback(net_ns_id)
                            .is_some_and(|lo| lo.ipv4.contains(&(addr, prefix_len)));
                        if let Err(errno) = validate_new_addr_flags(exists, hdr.flags) {
                            *msg = Some("ipv4: Address already assigned");
                            return Err(errno);
                        }
                        let new =
                            crate::iface::LoopbackChange::AddIpv4(addr, prefix_len, ifa_flags);
                        let add =
                            || crate::iface::change_namespace_loopback(net_ns_id, new).map(|_| ());
                        if exists {
                            return add();
                        }
                        let group = (&peer, ifa_flags);
                        return crate::igmp::add_address(net_ns_id, "lo", group, msg, add);
                    }
                    let admin = authority.for_iface(&iface_name)?;
                    let exists = ipv4_addrs_of(admin.iface_name())
                        .iter()
                        .any(|(existing, prefix)| *existing == addr && *prefix == prefix_len);
                    if let Err(errno) = validate_new_addr_flags(exists, hdr.flags) {
                        *msg = Some("ipv4: Address already assigned");
                        return Err(errno);
                    }
                    let add = || {
                        admin
                            .add_ipv4_flags(addr, peer, prefix_len, ifa_flags)
                            .map_err(admin_errno)
                    };
                    if exists {
                        return add();
                    }
                    let (net_ns_id, group) = (authority.net_ns_id, (&peer, ifa_flags));
                    return crate::igmp::add_address(net_ns_id, &iface_name, group, msg, add);
                }
                // `inet_rtm_deladdr`: find the device, then delete the first
                // address every supplied selector matches.
                let Some(iface_name) = iface_name_for_index_in(authority.net_ns_id, ifindex) else {
                    *msg = Some("ipv4: Device not found");
                    return Err(ENODEV);
                };
                let own_loopback = authority.own_loopback(&iface_name)?;
                let admin = match own_loopback {
                    Some(_) => None,
                    None => Some(authority.for_iface(&iface_name)?),
                };
                let configured = match own_loopback {
                    Some(net_ns_id) => crate::iface::namespace_loopback(net_ns_id)
                        .map_or_else(Vec::new, |lo| lo.ipv4),
                    None => ipv4_addrs_of(&iface_name),
                };
                let local = match local {
                    Some(raw) => {
                        Some(<[u8; 4]>::try_from(raw.get(..4).ok_or(EINVAL)?).map_err(|_| EINVAL)?)
                    }
                    None => None,
                };
                let address = match address {
                    Some(raw) => {
                        Some(<[u8; 4]>::try_from(raw.get(..4).ok_or(EINVAL)?).map_err(|_| EINVAL)?)
                    }
                    None => None,
                };
                let ifname = crate::iface::ifname_in(authority.net_ns_id, &iface_name);
                let label = find_attr(request, 8, IFA_LABEL).map(|raw| {
                    let end = raw.iter().position(|byte| *byte == 0).unwrap_or(raw.len());
                    &raw[..end]
                });
                let victim = configured.into_iter().find(|(addr, prefix)| {
                    local.is_none_or(|local| local == *addr)
                        && label.is_none_or(|label| label == ifname.as_bytes())
                        && address.is_none_or(|address| {
                            // `inet_ifa_match`: same subnet under the address's mask.
                            let mask = if *prefix == 0 {
                                0
                            } else {
                                u32::MAX << (32 - u32::from(*prefix))
                            };
                            let peer = u32::from_be_bytes(peer_of(&iface_name, *addr, *prefix));
                            prefix_len == *prefix
                                && (u32::from_be_bytes(address) ^ peer) & mask == 0
                        })
                });
                let Some((addr, prefix)) = victim else {
                    *msg = Some("ipv4: Address not found");
                    return Err(EADDRNOTAVAIL);
                };
                let before = addr4::held(authority.net_ns_id, &iface_name, ifindex, &ifname);
                let group = peer_of(&iface_name, addr, prefix);
                match (own_loopback, admin) {
                    (Some(net_ns_id), _) => {
                        crate::iface::change_namespace_loopback(
                            net_ns_id,
                            crate::iface::LoopbackChange::DelIpv4(addr, prefix),
                        )?;
                    }
                    (None, Some(admin)) => {
                        admin.del_ipv4(addr, prefix).map_err(admin_errno)?;
                    }
                    (None, None) => return Err(ENODEV),
                }
                if crate::ip_local::is_multicast(group) {
                    crate::igmp::end_address(authority.net_ns_id, &iface_name, &group);
                }
                let left = addr4::held(authority.net_ns_id, &iface_name, ifindex, &ifname);
                events.extend(addr4::told(&before, &left, (addr, prefix)));
                return Ok(());
            }
            match hdr.msg_type {
                RTM_NEWADDR => addr6::newaddr(request, hdr.flags, authority, msg),
                _ => addr6::deladdr(request, authority, msg),
            }
        }
        RTM_NEWROUTE | RTM_DELROUTE => {
            if request.len() < NLMSG_HDRLEN + 12 {
                return Err(EINVAL);
            }
            let family = request[NLMSG_HDRLEN];
            let prefix_len = request[NLMSG_HDRLEN + 1];
            // Route handlers exist for PF_INET / PF_INET6 only (see the
            // address branch): any other family is -EOPNOTSUPP.
            if !matches!(family, AF_INET | AF_INET6) {
                return Err(EOPNOTSUPP);
            }
            if (family == AF_INET && prefix_len > 32) || (family == AF_INET6 && prefix_len > 128) {
                if family == AF_INET {
                    // `rtm_to_fib_config`.
                    *msg = Some("Invalid prefix length");
                }
                return Err(EINVAL);
            }
            if next_hop::unsupported(request) {
                return Err(EOPNOTSUPP);
            }
            if family == AF_INET {
                check_rtmsg4(request, prefix_len, msg)?;
            } else if find_attr(request, 12, next_hop::RTA_VIA).is_some() {
                *msg = Some("IPv6 does not support RTA_VIA attribute");
                return Err(EINVAL);
            }
            let table = if let Some(raw) = find_attr(request, 12, RTA_TABLE) {
                if raw.len() != 4 {
                    return Err(EINVAL);
                }
                u32::from_ne_bytes(raw.try_into().map_err(|_| EINVAL)?)
            } else {
                u32::from(request[NLMSG_HDRLEN + 4])
            };
            // `fib_new_table`, `fib_get_table`: RT_TABLE_UNSPEC is main.
            let table = if table == 0 {
                crate::route::TABLE_MAIN
            } else {
                table
            };
            // A request that names no device is for the one the gateway is
            // reached through, or a delete for that of the first route it names.
            let oif = match find_attr(request, 12, RTA_OIF) {
                Some(raw) if raw.len() == 4 => {
                    u32::from_ne_bytes(raw.try_into().map_err(|_| EINVAL)?)
                }
                Some(_) => return Err(EINVAL),
                None => 0,
            };
            let nh_id = via_nexthop::named(authority, request, hdr.msg_type, msg)?;
            let kind = request[NLMSG_HDRLEN + 7];
            let name = match oif {
                0 => None,
                oif => Some(iface_name_for_index_in(authority.net_ns_id, oif).ok_or(ENODEV)?),
            };
            // The IPv6 routes that refuse their packets are shown as out of lo, and
            // named so. They are the namespace's, whatever its lo is.
            let of_lo = authority.net_admin
                && family == AF_INET6
                && name.as_deref() == Some("lo")
                && crate::route::refusal(kind).is_some();
            let named = name.as_deref().filter(|_| !of_lo);
            let named = named.map(|name| authority.for_iface(name)).transpose()?;
            let oif = name.as_deref();
            let onlink = next_hop::wants_onlink(request);
            if family == AF_INET6 {
                let dst = match find_attr(request, 12, RTA_DST) {
                    Some(raw) if raw.len() == 16 => raw.try_into().map_err(|_| EINVAL)?,
                    Some(_) => return Err(EINVAL),
                    None if prefix_len == 0 => [0; 16],
                    None => return Err(EINVAL),
                };
                // `ip6_route_info_create`, `fib6_locate`: only the prefix counts.
                let dst = crate::ipv6::addrs::prefix_of(&dst, prefix_len);
                let gateway = match find_attr(request, 12, RTA_GATEWAY) {
                    Some(raw) if raw.len() == 16 => {
                        let gw: [u8; 16] = raw.try_into().map_err(|_| EINVAL)?;
                        (gw != [0; 16]).then_some(gw)
                    }
                    Some(_) => return Err(EINVAL),
                    None => None,
                };
                let metric = match find_attr(request, 12, RTA_PRIORITY) {
                    Some(raw) if raw.len() == 4 => {
                        u32::from_ne_bytes(raw.try_into().map_err(|_| EINVAL)?)
                    }
                    Some(_) => return Err(EINVAL),
                    None => 0,
                };
                let protocol = request[NLMSG_HDRLEN + 5];
                if hdr.msg_type == RTM_DELROUTE {
                    let which = crate::ipv6::route::RouteKey {
                        table,
                        prefix: dst,
                        prefix_len,
                        iface: oif,
                        gateway,
                        metric,
                        protocol,
                    };
                    if let Some(raw) = multipath::attr(request) {
                        return multipath::delete6(authority, &which, raw, events, msg);
                    }
                    if let Some(event) = via_nexthop::delete6(authority, &which, nh_id)? {
                        events.push(event);
                        return Ok(());
                    }
                    let key = crate::AdminIpv6RouteKey {
                        table,
                        dst,
                        prefix_len,
                        gateway,
                        metric,
                        protocol,
                    };
                    let admin = match &named {
                        Some(admin) => admin.clone(),
                        // One that refuses its packets is found out of lo.
                        None => {
                            let net_ns_id = authority.net_ns_id;
                            let dev =
                                crate::ipv6::route::device_of_in(net_ns_id, &which).ok_or(ESRCH)?;
                            if authority.net_admin {
                                let gone = crate::ipv6::route::take_in(net_ns_id, &which, true);
                                events.push(ipv6_route_deleted(net_ns_id, &gone.ok_or(ESRCH)?));
                                return Ok(());
                            }
                            authority.for_iface(&dev)?
                        }
                    };
                    let gone = admin.del_ipv6_route(key, authority.net_admin);
                    // `ip6_route_del`: `int err = -ESRCH;`.
                    events.push(gone.map_err(admin_errno)?.ok_or(ESRCH)?);
                    return Ok(());
                }
                // `rtm_to_fib6_config`: an RTA_PREF other than low/high is
                // medium.
                let pref = match find_attr(request, 12, 20).and_then(|v| v.first().copied()) {
                    Some(p @ (crate::ipv6::route::PREF_LOW | crate::ipv6::route::PREF_HIGH)) => p,
                    _ => crate::ipv6::route::PREF_MEDIUM,
                };
                let mut route = crate::AdminIpv6Route {
                    table,
                    kind,
                    dst,
                    prefix_len,
                    gateway,
                    metric,
                    protocol,
                    pref,
                    metrics: asked_metrics(request, msg)?,
                    preferred_src: next_hop::source6(request)?,
                };
                let refuses = next_hop::check_type6(&mut route, msg)?;
                if nh_id != 0 {
                    let net_ns_id = authority.net_ns_id;
                    let event = via_nexthop::add6(net_ns_id, &route, nh_id, hdr.flags, msg)?;
                    events.push(event);
                    return Ok(());
                }
                if let Some(raw) = multipath::attr(request) {
                    let nlflags = hdr.flags;
                    let hops = multipath::hops6(authority, &route, raw, oif, onlink, msg)?;
                    let net_ns_id = authority.net_ns_id;
                    return multipath::add6(net_ns_id, &route, hops, nlflags, events, msg);
                }
                if refuses {
                    if !authority.net_admin {
                        return Err(EPERM);
                    }
                    let entry = route.out_of(alloc::string::String::from("lo"));
                    let net_ns_id = authority.net_ns_id;
                    next_hop::check_source6(net_ns_id, route.preferred_src, "lo", msg)?;
                    let share = route.share(1);
                    let added = crate::ipv6::route::insert_share_in(
                        net_ns_id, table, share, entry, hdr.flags, true,
                    )?;
                    events.push(ipv6_route_added(net_ns_id, &added));
                    return Ok(());
                }
                let net_ns_id = authority.net_ns_id;
                let source = route.preferred_src;
                let dev = next_hop::check6(net_ns_id, table, gateway, source, oif, onlink, msg)?;
                let admin = authority.for_iface(&dev)?;
                next_hop::check_source6(net_ns_id, source, &dev, msg)?;
                let added = admin.add_ipv6_route(route, hdr.flags, authority.net_admin);
                events.push(added.map_err(admin_errno)?);
                return Ok(());
            }
            let dst = match find_attr(request, 12, RTA_DST) {
                Some(raw) if raw.len() == 4 => raw.try_into().map_err(|_| EINVAL)?,
                Some(_) => return Err(EINVAL),
                None if prefix_len == 0 => [0; 4],
                None => return Err(EINVAL),
            };
            // `rtm_to_fib_config` + `fib_check_nh`: a zero RTA_GATEWAY is no
            // gateway (NetworkManager sends 0.0.0.0 on its prefix routes),
            // so the route is on-link and dumps without `via`.
            let gateway = next_hop::gateway4(
                find_attr(request, 12, RTA_GATEWAY),
                find_attr(request, 12, next_hop::RTA_VIA),
                msg,
            )?;
            let given_metric = match find_attr(request, 12, RTA_PRIORITY) {
                Some(raw) if raw.len() == 4 => {
                    Some(u32::from_ne_bytes(raw.try_into().map_err(|_| EINVAL)?))
                }
                Some(_) => return Err(EINVAL),
                None => None,
            };
            let preferred_src: Option<[u8; 4]> = match find_attr(request, 12, RTA_PREFSRC) {
                Some(raw) if raw.len() == 4 => Some(raw.try_into().map_err(|_| EINVAL)?),
                Some(_) => return Err(EINVAL),
                None => None,
            };
            let preferred_src = preferred_src.filter(|src| *src != [0; 4]);
            let tos = request[NLMSG_HDRLEN + 3];
            let protocol = request[NLMSG_HDRLEN + 5];
            let scope = request[NLMSG_HDRLEN + 6];
            if hdr.msg_type == RTM_DELROUTE {
                // `fib_table_delete`: the first alias at dst/len and tos whose
                // type, scope, preferred source, priority, gateway, oif and
                // protocol match every attribute the request carried; none →
                // -ESRCH. Matching on dst/oif alone deleted whichever default
                // route came first. RT_SCOPE_NOWHERE (255), which iproute2,
                // libnl and NetworkManager send, is any scope, and priority 0
                // any priority.
                let key = crate::AdminIpv4RouteKey {
                    dst,
                    prefix_len,
                    table,
                    kind,
                    tos,
                    metric: given_metric.filter(|metric| *metric != 0),
                    gateway,
                    protocol,
                    scope: (scope != 255).then_some(scope),
                    preferred_src,
                };
                let net_ns_id = authority.net_ns_id;
                if authority.net_admin {
                    let hops = multipath::named4(net_ns_id, request, msg)?;
                    let which = crate::route::RouteMatch {
                        hops: &hops,
                        nh_id,
                        metrics: find_attr(request, 12, RTA_METRICS),
                        ..key.of_device(oif)
                    };
                    let prefix = key.prefix();
                    let gone = crate::route::take_matching_in(net_ns_id, prefix, table, which)
                        .ok_or(ESRCH)?;
                    events.push(ipv4_route_deleted(&gone));
                    return Ok(());
                }
                let admin = match &named {
                    Some(admin) => admin.clone(),
                    None => {
                        let which = key.of_device(None);
                        let dev = crate::route::device_of_in(net_ns_id, key.prefix(), table, which);
                        authority.for_iface(&dev.ok_or(ESRCH)?)?
                    }
                };
                let gone = admin.del_ipv4_route(key).map_err(admin_errno)?;
                events.push(gone.ok_or(ESRCH)?);
                return Ok(());
            }
            let metric = given_metric.unwrap_or(0);
            // Only a new route's scope is validated (`fib_create_info`:
            // `fc_scope > RT_SCOPE_HOST` is -EINVAL).
            // LINUX-GAP: RT_SCOPE_SITE (200) and the other user scopes.
            let scope = match scope {
                0 => crate::route::Scope::Universe,
                253 => crate::route::Scope::Link,
                254 => crate::route::Scope::Host,
                _ => return Err(EINVAL),
            };
            let mut route = crate::AdminIpv4Route {
                dst,
                prefix_len,
                gateway,
                preferred_src,
                metric,
                scope,
                table,
                kind,
                protocol,
                tos,
                onlink,
                metrics: asked_metrics(request, msg)?,
            };
            let several = multipath::attr(request);
            let has_hops = oif.is_some() || several.is_some();
            let refuses = next_hop::check_type4(&mut route, has_hops, msg)?;
            if nh_id != 0 {
                let net_ns_id = authority.net_ns_id;
                events.extend(via_nexthop::add4(net_ns_id, &route, nh_id, hdr.flags, msg)?);
                return Ok(());
            }
            if let Some(raw) = several {
                events.extend(multipath::add4(
                    authority, &route, raw, oif, hdr.flags, msg,
                )?);
                return Ok(());
            }
            if refuses {
                if !authority.net_admin {
                    return Err(EPERM);
                }
                let none = alloc::string::String::new();
                let alias = route.out_of(authority.net_ns_id, none);
                events.extend(insert_ipv4_route(alias, hdr.flags, true)?);
                return Ok(());
            }
            let dev =
                next_hop::check4(authority.net_ns_id, table, scope, gateway, oif, onlink, msg)?;
            next_hop::check_source4(authority.net_ns_id, preferred_src, msg)?;
            let told = authority
                .for_iface(&dev)?
                .add_ipv4_route(route, hdr.flags, authority.net_admin)
                .map_err(admin_errno)?;
            events.extend(told);
            Ok(())
        }
        RTM_NEWNEIGH | RTM_DELNEIGH if request.get(NLMSG_HDRLEN) == Some(&dump::AF_BRIDGE) => {
            if !authority.net_admin {
                return Err(EPERM);
            }
            let add = hdr.msg_type == RTM_NEWNEIGH;
            dump::fdb_apply(authority.net_ns_id, request, add, msg)
        }
        RTM_NEWNEIGH | RTM_DELNEIGH if proxy_neigh::is_named(request) => {
            if !authority.net_admin {
                return Err(EPERM);
            }
            let enters = hdr.msg_type == RTM_NEWNEIGH;
            proxy_neigh::apply(authority.net_ns_id, request, enters, msg)
        }
        RTM_NEWNEIGH | RTM_DELNEIGH => {
            if request.len() < NLMSG_HDRLEN + 12 {
                return Err(EINVAL);
            }
            let family = request[NLMSG_HDRLEN];
            let ifindex = u32::from_ne_bytes(request[20..24].try_into().map_err(|_| EINVAL)?);
            let iface_name = iface_name_for_index_in(authority.net_ns_id, ifindex).ok_or(ENODEV)?;
            let admin = authority.for_iface(&iface_name)?;
            let state = u16::from_ne_bytes(request[24..26].try_into().map_err(|_| EINVAL)?);
            let flags = request[26];
            let Some(dst) = find_attr(request, 12, NDA_DST) else {
                // `neigh_add` / `neigh_delete`.
                *msg = Some("Network address not specified");
                return Err(EINVAL);
            };
            let mac = match find_attr(request, 12, NDA_LLADDR) {
                Some(raw) if raw.len() == 6 => Some(raw.try_into().map_err(|_| EINVAL)?),
                Some(_) => return Err(EINVAL),
                None => None,
            };
            let exists = match family {
                AF_INET if dst.len() == 4 => <[u8; 4]>::try_from(dst)
                    .is_ok_and(|ip| crate::arp_cache::get_entry(admin.iface_name(), ip).is_some()),
                AF_INET6 if dst.len() == 16 => {
                    crate::ipv6::ndp::neigh_list_in(admin.net_ns_id().map_err(admin_errno)?)
                        .iter()
                        .any(|entry| entry.iface == admin.iface_name() && entry.ip == dst)
                }
                // Short NDA_DST for a known table: "Invalid network address".
                AF_INET | AF_INET6 => {
                    *msg = Some("Invalid network address");
                    return Err(EINVAL);
                }
                // `neigh_find_table()` found no table for this family.
                _ => return Err(EAFNOSUPPORT),
            };
            if hdr.msg_type == RTM_NEWNEIGH {
                validate_new_neigh_flags(exists, hdr.flags)?;
            } else if !exists {
                return Err(ENOENT);
            }
            match (hdr.msg_type, family) {
                (RTM_DELNEIGH, AF_INET) if dst.len() == 4 => admin
                    .del_ipv4_neighbor(dst.try_into().map_err(|_| EINVAL)?)
                    .map_err(admin_errno),
                (RTM_NEWNEIGH, AF_INET) if dst.len() == 4 => admin
                    .set_ipv4_neighbor(
                        dst.try_into().map_err(|_| EINVAL)?,
                        mac.ok_or(EINVAL)?,
                        state & (NUD_PERMANENT | NUD_NOARP) != 0,
                    )
                    .map_err(admin_errno),
                (RTM_DELNEIGH, AF_INET6) if dst.len() == 16 => admin
                    .del_ipv6_neighbor(dst.try_into().map_err(|_| EINVAL)?)
                    .map_err(admin_errno),
                (RTM_NEWNEIGH, AF_INET6) if dst.len() == 16 => {
                    let lasts = state & (NUD_PERMANENT | NUD_NOARP) != 0;
                    if lasts && mac.is_none() {
                        // `__neigh_update`.
                        *msg = Some("No link layer address given");
                        return Err(EINVAL);
                    }
                    let state = if lasts || state & NUD_REACHABLE != 0 {
                        crate::ipv6::ndp::NeighState::Reachable
                    } else if state & NUD_STALE != 0 {
                        crate::ipv6::ndp::NeighState::Stale
                    } else if state & NUD_DELAY != 0 {
                        crate::ipv6::ndp::NeighState::Delay
                    } else if state & NUD_PROBE != 0 {
                        crate::ipv6::ndp::NeighState::Probe
                    } else if state & NUD_INCOMPLETE != 0 {
                        crate::ipv6::ndp::NeighState::Incomplete
                    } else {
                        return Err(EINVAL);
                    };
                    admin
                        .set_ipv6_neighbor(
                            dst.try_into().map_err(|_| EINVAL)?,
                            mac,
                            state,
                            flags & NTF_ROUTER != 0,
                            lasts,
                        )
                        .map_err(admin_errno)
                }
                _ => Err(EINVAL),
            }
        }
        RTM_NEWRULE | RTM_DELRULE => rule::apply(request, &hdr, authority, msg, events),
        addrlabel::RTM_NEWADDRLABEL | addrlabel::RTM_DELADDRLABEL => {
            if !authority.net_admin {
                return Err(EPERM);
            }
            let add = hdr.msg_type == addrlabel::RTM_NEWADDRLABEL;
            let replace = hdr.flags & NLM_F_REPLACE != 0;
            addrlabel::change(authority.net_ns_id, request, add, replace, msg)
        }
        neightbl::RTM_SETNEIGHTBL => {
            if !authority.net_admin {
                return Err(EPERM);
            }
            neightbl::set(authority.net_ns_id, request, msg)
        }
        RTM_NEWMDB | RTM_DELMDB => {
            if !authority.net_admin {
                return Err(EPERM);
            }
            let add = hdr.msg_type == RTM_NEWMDB;
            mdb::change(authority.net_ns_id, request, add, hdr.flags, msg)
        }
        RTM_NEWQDISC | RTM_DELQDISC => {
            /// `RTNLGRP_TC` as a legacy group mask.
            const TC_GROUP: u32 = 1 << (4 - 1);
            let told = apply_qdisc_mutation(request, hdr.msg_type, authority)?;
            if !told.is_empty() {
                events.push((TC_GROUP, told));
            }
            Ok(())
        }
        RTM_DELLINK => rtnl_dellink(request, authority, msg, answers),
        // `rtnetlink_rcv_msg` asks this before it looks for a handler, and there
        // is none.
        RTM_DELNSID if !authority.net_admin => Err(EPERM),
        _ => Err(EOPNOTSUPP),
    }
}

fn is_mutation(msg_type: u16) -> bool {
    matches!(
        msg_type,
        RTM_NEWLINK
            | RTM_DELLINK
            | RTM_SETLINK
            | RTM_NEWADDR
            | RTM_DELADDR
            | RTM_NEWROUTE
            | RTM_DELROUTE
            | RTM_NEWNEIGH
            | RTM_DELNEIGH
            | RTM_NEWQDISC
            | RTM_DELQDISC
            | RTM_NEWRULE
            | RTM_DELRULE
            | RTM_NEWNSID
            | RTM_DELNSID
            | RTM_NEWNEXTHOP
            | RTM_DELNEXTHOP
            | addrlabel::RTM_NEWADDRLABEL
            | addrlabel::RTM_DELADDRLABEL
            | neightbl::RTM_SETNEIGHTBL
            | RTM_NEWMDB
            | RTM_DELMDB
    )
}

/// Parse every aligned `nlmsghdr` in one netlink datagram and build a single
/// ordered reply queue. Linux permits callers to batch multiple requests in
/// one `sendmsg`; each request retains its own sequence number. Successful
/// requests carrying `NLM_F_ACK` receive an `NLMSG_ERROR` with error zero
/// after their dump. A malformed message length rejects the whole datagram.
pub fn build_replies(datagram: &[u8]) -> Result<Vec<Vec<u8>>, ()> {
    build_replies_authorized(datagram, None)
}

pub fn build_replies_authorized(
    datagram: &[u8],
    admin: Option<&crate::AdminHandle>,
) -> Result<Vec<Vec<u8>>, ()> {
    build_replies_with_options(datagram, admin, ReplyOptions::default())
}

#[derive(Copy, Clone, Debug, Default)]
pub struct ReplyOptions<'a> {
    pub ext_ack: bool,
    pub cap_ack: bool,
    pub strict_check: bool,
    /// The sender is `netlink_net_capable(CAP_NET_ADMIN)` in the socket's
    /// network namespace: it may change any of that namespace's devices.
    pub net_admin: bool,
    /// Resolves the network namespaces that a link request names; without it
    /// such a request is -EINVAL.
    pub nets: Option<&'a dyn link_ops::LinkNets>,
    /// The sender's port, which the messages about its changes have as `nlmsg_pid`; 0
    /// for none. With NLM_F_ECHO these are among the replies too.
    pub portid: u32,
    /// How many bytes of answers the sender's queue takes at most, if that is limited.
    pub room: Option<usize>,
}

pub fn build_replies_with_options(
    datagram: &[u8],
    admin: Option<&crate::AdminHandle>,
    options: ReplyOptions<'_>,
) -> Result<Vec<Vec<u8>>, ()> {
    build_replies_with_options_in(0, datagram, admin, options)
}

pub fn build_replies_with_options_in(
    net_ns_id: u64,
    datagram: &[u8],
    admin: Option<&crate::AdminHandle>,
    options: ReplyOptions<'_>,
) -> Result<Vec<Vec<u8>>, ()> {
    build_replies_and_notifications_in(net_ns_id, datagram, admin, options).map(|(r, _)| r)
}

/// The dump that `request` asks for, one whole message sent in namespace
/// `net_ns_id`: the socket reads it as it has room (`netlink_dump_start`).
/// `None` where [`build_replies_and_notifications_in`] has the answer.
pub fn dump_of(
    net_ns_id: u64,
    request: &[u8],
    options: ReplyOptions<'_>,
) -> Option<alloc::boxed::Box<crate::netlink_dump::Dump>> {
    let hdr = parse_hdr(request)?;
    let request = request.get(..hdr.len as usize)?;
    let asks = hdr.flags & NLM_F_REQUEST != 0 && hdr.flags & NLM_F_DUMP != 0;
    if !asks || request.len() <= NLMSG_HDRLEN || !dump::is_dump_type(hdr.msg_type) {
        return None;
    }
    dump::start(net_ns_id, request, options.strict_check, options.net_admin)
}

/// The unicast replies and the `(multicast group, message)` notifications
/// a request produced.
pub type RepliesAndNotifications = (Vec<Vec<u8>>, Vec<(u32, Vec<u8>)>);

/// [`build_replies_with_options_in`] together with the multicast
/// notifications of the mutations that succeeded, as
/// `(legacy group mask, message)` in request order. Of the link mutations only a
/// move to another namespace has one here, that the device is gone. A new device, each
/// change of one and its end go to the event sink when they are made, and with NLM_F_ECHO
/// the messages about a new device and its end are among the replies. The notifications of
/// neighbours and of IPv4 addresses are the request's, as
/// [`successful_mutation_notifications_in`] builds them.
pub fn build_replies_and_notifications_in(
    net_ns_id: u64,
    datagram: &[u8],
    admin: Option<&crate::AdminHandle>,
    options: ReplyOptions<'_>,
) -> Result<RepliesAndNotifications, ()> {
    let admin = admin.filter(|admin| admin.net_ns_id() == Ok(net_ns_id));
    let mut offset = 0usize;
    let mut replies = Vec::new();
    let mut notifications = Vec::new();
    // Mutation failures whose Linux handler sets an extended-ACK message:
    // `(index into replies, text)`.
    let mut ext_ack_msgs: Vec<(usize, &'static str)> = Vec::new();

    // Linux `netlink_rcv_skb`: walk while a whole header remains, and stop
    // (silently — sendmsg still returns the full length) at a header whose
    // nlmsg_len is below NLMSG_HDRLEN or past the end. iproute2 sends its
    // RTM_GETADDR dump in a zero-padded 152-byte buffer, so the walk must end
    // at the trailing nlmsg_len == 0 header instead of failing the send.
    while datagram.len() - offset >= NLMSG_HDRLEN {
        let remaining = &datagram[offset..];
        let Some(hdr) = parse_hdr(remaining) else {
            break;
        };
        let msg_len = hdr.len as usize;
        if msg_len < NLMSG_HDRLEN || msg_len > remaining.len() {
            break;
        }
        let request = &remaining[..msg_len];
        // `msglen = NLMSG_ALIGN(nlmsg_len)`, clamped to what is left.
        let advance = nlmsg_align(msg_len).min(remaining.len());
        offset += advance;
        let wants_ack = hdr.flags & NLM_F_ACK != 0;

        // `netlink_rcv_skb`: only requests are handled by the kernel, and
        // control messages are skipped; either is ACKed (error 0) only on
        // NLM_F_ACK.
        if hdr.flags & NLM_F_REQUEST == 0 || hdr.msg_type < NLMSG_MIN_TYPE {
            if wants_ack {
                replies.push(build_ack(hdr.seq, request));
            }
            continue;
        }
        // `rtnetlink_rcv_msg`: an out-of-range type is -EOPNOTSUPP; a
        // message without even a one-byte `rtgenmsg` is ignored (returns 0).
        if hdr.msg_type > RTM_MAX {
            replies.push(build_error(EOPNOTSUPP, hdr.seq, 0, request));
            continue;
        }
        if msg_len - NLMSG_HDRLEN < 1 {
            if wants_ack {
                replies.push(build_ack(hdr.seq, request));
            }
            continue;
        }
        if is_mutation(hdr.msg_type) {
            let authority = MutationAuthority {
                delegated: admin,
                net_admin: options.net_admin,
                net_ns_id,
                nets: options.nets,
                sender: Sender {
                    portid: options.portid,
                    seq: hdr.seq,
                    report: hdr.flags & NLM_F_ECHO != 0,
                    room: options.room.unwrap_or(usize::MAX),
                },
            };
            let mut msg = None;
            let mut events = Vec::new();
            let mut answers = Answers::default();
            let result = if matches!(hdr.msg_type, RTM_NEWNEXTHOP | RTM_DELNEXTHOP) {
                // The listeners are told by it.
                let told = nexthop::change(request, &hdr, &authority, &mut msg);
                told.map(|answers| replies.extend(answers))
            } else {
                apply_mutation(request, &authority, &mut msg, &mut events, &mut answers)
            };
            // The sender hears of its change before the ACK.
            replies.append(&mut answers.messages);
            let has_events = matches!(
                hdr.msg_type,
                RTM_NEWLINK | RTM_SETLINK | RTM_DELLINK | RTM_NEWNSID
            ) || !events.is_empty();
            if result.is_ok() && !has_events {
                events.extend(request_notification(net_ns_id, request, &hdr));
            }
            // With an error too: a device that moved before a later change failed, or the
            // next hops of a route before the one that was refused.
            for (_, message) in &mut events {
                if names_sender(message) {
                    authority.sender.stamp(message);
                }
                if is_echoed(request, message, options.portid) {
                    replies.push(message.clone());
                }
            }
            notifications.extend(events);
            match result {
                Ok(()) => {
                    if wants_ack {
                        replies.push(build_ack(hdr.seq, request));
                    }
                }
                Err(errno) => {
                    if let Some(text) = msg {
                        ext_ack_msgs.push((replies.len(), text));
                    }
                    replies.push(build_error(errno, hdr.seq, 0, request));
                }
            }
            continue;
        }
        // A dump that starts is never ACKed: `__netlink_dump_start` returns
        // -EINTR and `netlink_rcv_skb` skips the ACK. Its errors travel in
        // the terminating NLMSG_DONE instead (`netlink_dump_done`).
        if hdr.flags & NLM_F_DUMP != 0 && dump::is_dump_type(hdr.msg_type) {
            replies.extend(dump::run(
                net_ns_id,
                request,
                options.strict_check,
                options.ext_ack,
                options.nets,
                options.net_admin,
            ));
            continue;
        }
        let mut msg = None;
        let strict = options.strict_check;
        let one = if hdr.msg_type == RTM_GETNSID {
            Some(nsid::getid(
                request,
                net_ns_id,
                strict,
                options.nets,
                &mut msg,
            ))
        } else {
            get_one(net_ns_id, request, strict, options.nets, &mut msg)
        };
        if let Some(answer) = one {
            match answer {
                Ok(reply) => {
                    replies.push(reply);
                    if wants_ack {
                        replies.push(build_ack(hdr.seq, request));
                    }
                }
                Err(errno) => {
                    ext_ack_msgs.extend(msg.map(|text| (replies.len(), text)));
                    replies.push(build_error(errno, hdr.seq, 0, request));
                }
            }
            continue;
        }
        // A doit's error is its (only) ACK; a successful doit's reply is
        // followed by the ACK when NLM_F_ACK asked for one.
        let answer = build_get_in(
            net_ns_id,
            request,
            options.strict_check,
            options.ext_ack,
            options.nets,
            options.net_admin,
        );
        let failed = answer
            .iter()
            .any(|message| parse_hdr(message).is_some_and(|reply| reply.msg_type == NLMSG_ERROR));
        replies.extend(answer);
        if wants_ack && !failed {
            replies.push(build_ack(hdr.seq, request));
        }
    }
    for (index, reply) in replies.iter_mut().enumerate() {
        if options.cap_ack {
            cap_acknowledgement(reply);
        }
        if options.ext_ack {
            if let Some((_, text)) = ext_ack_msgs.iter().find(|(at, _)| *at == index) {
                append_extended_ack(reply, text);
            }
        }
    }
    Ok((replies, notifications))
}

/// One link notification: `link` as an `RTM_NEWLINK` / `RTM_DELLINK`
/// multicast (`rtnl_fill_ifinfo`, kernel-originated: seq and pid 0) for
/// `RTNLGRP_LINK` (legacy mask 1). `change` is `ifi_change`: the flags that
/// changed, or all for a device that comes or goes.
fn link_notification(link: &LinkInfo, msg_type: u16, change: u32) -> (u32, Vec<u8>) {
    let mut message = build_newlink(link, 0, 0, true, 0);
    clear_multipart(&mut message);
    message[4..6].copy_from_slice(&msg_type.to_ne_bytes());
    message[6..8].copy_from_slice(&0u16.to_ne_bytes());
    message[28..32].copy_from_slice(&change.to_ne_bytes());
    (1, message)
}

/// [`link_change_message`] for a device that goes, or whose flags are as before.
fn link_message(net_ns_id: u64, name: &str, msg_type: u16) -> Option<(u32, Vec<u8>)> {
    let change = if msg_type == RTM_DELLINK { u32::MAX } else { 0 };
    link_change_message(net_ns_id, name, msg_type, change)
}

/// [`link_notification`] for device `name` of `net_ns_id` as it is now; an
/// `RTM_DELLINK` shows it closed (`dev_close_many` runs before the message
/// is built).
fn link_change_message(
    net_ns_id: u64,
    name: &str,
    msg_type: u16,
    change: u32,
) -> Option<(u32, Vec<u8>)> {
    let mut link = enumerate_in(net_ns_id)
        .0
        .into_iter()
        .find(|link| link.name == name)?;
    if msg_type == RTM_DELLINK {
        link.flags &= !(IFF_UP | IFF_RUNNING | IFF_LOWER_UP);
    }
    Some(link_notification(&link, msg_type, change))
}

/// Delivery for `NETLINK_ROUTE` multicasts the kernel originates outside a
/// netlink request: `(net_ns_id, legacy group mask, message)`. Installed by
/// the socket layer, which queues `message` on every route socket of
/// `net_ns_id` subscribed to the group (Linux `rtnl_notify` →
/// `nlmsg_notify` → `netlink_broadcast`).
pub type RouteEventSink = fn(net_ns_id: u64, group_mask: u32, message: &[u8]);

static ROUTE_EVENT_SINK: narf_lib::sync::IrqSafeSpinLock<Option<RouteEventSink>> =
    narf_lib::sync::IrqSafeSpinLock::new(None);

/// Delivery for a multicast about the change that the socket with port `except` asked
/// for: as [`RouteEventSink`], but not to that one.
pub type RouteReportSink = fn(net_ns_id: u64, group_mask: u32, message: &[u8], except: u32);

static ROUTE_REPORT_SINK: narf_lib::sync::IrqSafeSpinLock<Option<RouteReportSink>> =
    narf_lib::sync::IrqSafeSpinLock::new(None);

/// Install the sink for [`RouteReportSink`].
pub fn install_report_sink(sink: RouteReportSink) {
    *ROUTE_REPORT_SINK.lock() = Some(sink);
}

/// Install the kernel-originated multicast sink, returning the previous one
/// so an in-kernel test that captures events can restore the socket layer's.
pub fn install_event_sink(sink: RouteEventSink) -> Option<RouteEventSink> {
    ROUTE_EVENT_SINK.lock().replace(sink)
}

/// Remove the sink (a capturing test with no prior sink to restore).
pub fn clear_event_sink() {
    *ROUTE_EVENT_SINK.lock() = None;
}

/// Linux `rtmsg_ifinfo` for a device `name` that comes or goes: multicast its
/// current link state to `RTNLGRP_LINK` in `net_ns_id`. What a netlink request
/// did rides the request's notifications instead.
pub fn rtmsg_ifinfo(net_ns_id: u64, name: &str, msg_type: u16) {
    crate::iface::flags::told(name);
    multicast_link(net_ns_id, name, msg_type, u32::MAX);
}

/// Linux `rtmsg_ifinfo` for the device `name` whose flags `changed` are others
/// now, or with 0 for another change the kernel makes on its own, such as a
/// driver reporting carrier. Without it a listener such as NetworkManager keeps
/// the carrier it saw when it opened the device and never activates the link.
pub fn rtmsg_ifinfo_change(net_ns_id: u64, name: &str, changed: u32) {
    multicast_link(net_ns_id, name, RTM_NEWLINK, changed);
}

#[inline(never)]
fn multicast_link(net_ns_id: u64, name: &str, msg_type: u16, change: u32) {
    if ROUTE_EVENT_SINK.lock().is_none() || crate::iface::flags::is_quiet(name) {
        return;
    }
    if let Some((group_mask, message)) = link_change_message(net_ns_id, name, msg_type, change) {
        multicast(net_ns_id, group_mask, &message);
    }
}

/// A message about a change of the routes for its listeners, and the legacy mask of their
/// group.
pub type RouteEvent = (u32, Vec<u8>);

/// `rtmsg_fib` with RTM_DELROUTE for a route that the kernel took away itself.
pub(crate) fn route_gone(net_ns_id: u64, alias: &crate::route::FibAlias) {
    let (group_mask, message) = ipv4_route_deleted(alias);
    multicast(net_ns_id, group_mask, &message);
}

/// `rtmsg_fib` with RTM_DELROUTE.
pub(crate) fn ipv4_route_deleted(alias: &crate::route::FibAlias) -> RouteEvent {
    via_nexthop::event4(alias, RTM_DELROUTE, 0)
}

/// `fib_table_insert`: see [`via_nexthop::insert4`].
pub(crate) fn insert_ipv4_route(
    alias: crate::route::FibAlias,
    nlflags: u16,
    any_iface: bool,
) -> Result<Option<RouteEvent>, i32> {
    via_nexthop::insert4(alias, nlflags, any_iface)
}

/// `RTNLGRP_IPV6_ROUTE` as a legacy group mask.
const IPV6_ROUTE_GROUP: u32 = 1 << (11 - 1);

/// `inet6_rt_notify` for the IPv6 route `added`.
pub(crate) fn ipv6_route_added(net_ns_id: u64, added: &crate::ipv6::route::Added) -> RouteEvent {
    let told = Told6::with_flags(RTM_NEWROUTE, added.flags);
    ipv6_route_event(net_ns_id, &added.group, told)
}

/// `inet6_rt_notify` for the IPv6 route `gone`, or the siblings of which one message tells
/// (`__ip6_del_rt_siblings`).
pub(crate) fn ipv6_route_deleted(net_ns_id: u64, gone: &crate::ipv6::route::Group) -> RouteEvent {
    ipv6_route_event(net_ns_id, gone, Told6::of(RTM_DELROUTE))
}

fn ipv6_route_event(net_ns_id: u64, group: &crate::ipv6::route::Group, told: Told6) -> RouteEvent {
    if group.nh.is_some() {
        return via_nexthop::event6(group, told.msg_type, told.flags);
    }
    let hops = group.routes.iter().map(|sibling| Hop6 {
        route: &sibling.route,
        ifindex: ifindex_for_name_in(net_ns_id, &sibling.route.iface).unwrap_or(0),
        weight: sibling.weight,
        flags: sibling.flags,
    });
    (
        IPV6_ROUTE_GROUP,
        told.message(group, &hops.collect::<Vec<_>>()),
    )
}

/// What a message about an IPv6 route tells of it.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Told6 {
    /// RTM_NEWROUTE, RTM_DELROUTE.
    msg_type: u16,
    flags: u16,
    /// RTA_DEL_REASON, 0 for none.
    reason: u32,
}

impl Told6 {
    /// A change of the kernel's own: a route that is new, the first of its prefix and
    /// metric, or one that is gone.
    pub(crate) fn of(msg_type: u16) -> Self {
        Self {
            msg_type,
            flags: match msg_type {
                RTM_NEWROUTE => NLM_F_CREATE | NLM_F_EXCL,
                _ => 0,
            },
            reason: 0,
        }
    }

    /// The lifetime of the route is over (`RT_DEL_REASON_EXPIRED`).
    pub(crate) fn expired() -> Self {
        Self {
            reason: 1,
            ..Self::of(RTM_DELROUTE)
        }
    }

    /// A router advertised the route with a lifetime of 0 (`RT_DEL_REASON_RA_WITHDRAWN`).
    pub(crate) fn withdrawn() -> Self {
        Self {
            reason: 2,
            ..Self::of(RTM_DELROUTE)
        }
    }

    /// [`Self::of`] a route that has `flags`.
    pub(crate) fn with_flags(msg_type: u16, flags: u16) -> Self {
        Self {
            flags,
            ..Self::of(msg_type)
        }
    }

    /// `rt6_fill_node` for `group`, whose next hops are `hops`.
    fn message(&self, group: &crate::ipv6::route::Group, hops: &[Hop6<'_>]) -> Vec<u8> {
        let node = Node6 {
            table: group.table,
            kind: group.kind,
            rtm_flags: 0,
            metrics: group.metrics,
            mtu: None,
            prefsrc: group.prefsrc,
            hops,
            nh: None,
            packets: None,
        };
        let mut message = build_route_v6(&node, 0, 0);
        message[4..6].copy_from_slice(&self.msg_type.to_ne_bytes());
        message[6..8].copy_from_slice(&self.flags.to_ne_bytes());
        self.push_reason(&mut message);
        message
    }

    fn push_reason(&self, message: &mut Vec<u8>) {
        const RTA_DEL_REASON: u16 = 32;
        if self.reason != 0 {
            append_attr(message, RTA_DEL_REASON, &self.reason.to_ne_bytes());
        }
    }
}

/// `rtnl_notify` for a message of the kernel's own to namespace `net_ns_id`.
fn multicast(net_ns_id: u64, group_mask: u32, message: &[u8]) {
    let sink = *ROUTE_EVENT_SINK.lock();
    if let Some(sink) = sink {
        sink(net_ns_id, group_mask, message);
    }
}

/// What `unregister_netdevice_many_notify` tells `RTNLGRP_LINK` of a device,
/// built while that is there.
#[derive(Debug)]
pub(crate) struct GoneLink {
    name: alloc::string::String,
    net_ns_id: u64,
    was_up: bool,
    group_mask: u32,
    /// The `RTM_DELLINK`.
    message: Vec<u8>,
}

impl GoneLink {
    /// `None` for a device that nobody was told of, or if nobody can be.
    #[inline(never)]
    pub(crate) fn of(name: &str) -> Option<Self> {
        if ROUTE_EVENT_SINK.lock().is_none() || crate::iface::flags::is_quiet(name) {
            return None;
        }
        let (net_ns_id, was_up) =
            crate::iface::with_features(name, |dev| (dev.net_ns_id, dev.link_up)).ok()?;
        let (group_mask, message) = link_message(net_ns_id, name, RTM_DELLINK)?;
        Some(Self {
            name: alloc::string::String::from(name),
            net_ns_id,
            was_up,
            group_mask,
            message,
        })
    }

    /// `netif_close_many`: a device that was up is closed first.
    #[inline(never)]
    pub(crate) fn tell_closed(&self) {
        if self.was_up {
            let mut message = self.message.clone();
            message[4..6].copy_from_slice(&RTM_NEWLINK.to_ne_bytes());
            message[28..32].copy_from_slice(&(IFF_UP | IFF_RUNNING).to_ne_bytes());
            multicast(self.net_ns_id, self.group_mask, &message);
        }
    }

    pub(crate) fn tell_gone(&self) {
        let asked_for = DELETION
            .lock()
            .take_if(|deletion| deletion.name == self.name);
        let Some(mut deletion) = asked_for else {
            multicast(self.net_ns_id, self.group_mask, &self.message);
            return;
        };
        let link = (self.group_mask, self.message.clone());
        let sender = deletion.sender;
        sender.notify_link(self.net_ns_id, link, &mut deletion.answers);
        *DELETION.lock() = Some(deletion);
    }
}

/// Linux `rtnetlink_event`: the `RTM_NEWLINK` for `event` on `dev`, which the
/// notifier chain calls for each. Events outside its list send
/// nothing; `IFLA_EVENT` says which one it was where it has a number of its
/// own (`rtnl_get_event`).
#[inline(never)]
pub(crate) fn rtnetlink_event(event: u32, dev: &crate::iface::NetIfaceSnapshot) {
    use crate::netdev_notifier as nn;
    let ifla_event: u32 = match event {
        nn::NETDEV_REBOOT => 1,
        nn::NETDEV_FEAT_CHANGE => 2,
        nn::NETDEV_BONDING_FAILOVER => 3,
        nn::NETDEV_NOTIFY_PEERS => 4,
        nn::NETDEV_RESEND_IGMP => 5,
        nn::NETDEV_CHANGEINFODATA => 6,
        nn::NETDEV_CHANGEMTU
        | nn::NETDEV_CHANGEADDR
        | nn::NETDEV_CHANGENAME
        | nn::NETDEV_POST_TYPE_CHANGE
        | nn::NETDEV_CHANGEUPPER
        | nn::NETDEV_CHANGELOWERSTATE
        | nn::NETDEV_CHANGE_TX_QUEUE_LEN => 0,
        _ => return,
    };
    let Some(sink) = *ROUTE_EVENT_SINK.lock() else {
        return;
    };
    if crate::iface::flags::is_quiet(&dev.name) {
        return;
    }
    let Some((group_mask, mut message)) = link_message(dev.net_ns_id, &dev.name, RTM_NEWLINK)
    else {
        return;
    };
    if ifla_event != 0 {
        append_attr(&mut message, IFLA_EVENT, &ifla_event.to_ne_bytes());
    }
    sink(dev.net_ns_id, group_mask, &message);
}

/// `RTNLGRP_IPV6_IFADDR` as a legacy group mask.
const IPV6_IFADDR_GROUP: u32 = 1 << (9 - 1);

/// `inet6_ifa_notify`: `addr` as it is now, kernel-originated.
fn ifaddr6_message(ifa: &crate::ipv6::addrs::Ifa, ifindex: u32) -> Vec<u8> {
    let mut message = build_ifaddr6(ifa, ifindex, 0, 0);
    clear_multipart(&mut message);
    message
}

/// Multicast the state of an IPv6 address as `msg_type` (RTM_NEWADDR, RTM_DELADDR), whoever
/// changed it. NetworkManager waits for the end of its duplicate address detection.
pub(crate) fn rtmsg_ifaddr6(net_ns_id: u64, msg_type: u16, ifa: &crate::ipv6::addrs::Ifa) {
    let Some(sink) = *ROUTE_EVENT_SINK.lock() else {
        return;
    };
    if let Some(ifindex) = ifindex_for_name_in(net_ns_id, &ifa.addr.iface) {
        let mut message = ifaddr6_message(ifa, ifindex);
        message[4..6].copy_from_slice(&msg_type.to_ne_bytes());
        sink(net_ns_id, IPV6_IFADDR_GROUP, &message);
    }
}

/// `inet6_rt_notify`: multicast IPv6 routes that the kernel changed on its own.
pub(crate) fn rtmsg_routes6(net_ns_id: u64, told: Told6, groups: &[crate::ipv6::route::Group]) {
    let Some(sink) = *ROUTE_EVENT_SINK.lock() else {
        return;
    };
    // Routes that go with a device are many, and out of one.
    let mut last: Option<(&str, Option<u32>)> = None;
    for group in groups {
        if group.nh.is_some() {
            let (mask, mut message) = via_nexthop::event6(group, told.msg_type, told.flags);
            told.push_reason(&mut message);
            sink(net_ns_id, mask, &message);
            continue;
        }
        let mut hops = Vec::new();
        for sibling in &group.routes {
            let iface = sibling.route.iface.as_str();
            let ifindex = match last {
                Some((known, ifindex)) if known == iface => ifindex,
                _ => ifindex_for_name_in(net_ns_id, iface),
            };
            last = Some((iface, ifindex));
            hops.extend(ifindex.map(|ifindex| Hop6 {
                route: &sibling.route,
                ifindex,
                weight: sibling.weight,
                flags: sibling.flags,
            }));
        }
        if hops.is_empty() {
            continue;
        }
        sink(net_ns_id, IPV6_ROUTE_GROUP, &told.message(group, &hops));
    }
}

fn cap_acknowledgement(message: &mut Vec<u8>) {
    let Some(hdr) = parse_hdr(message) else {
        return;
    };
    if hdr.msg_type != NLMSG_ERROR || message.len() < NLMSG_HDRLEN + 4 + NLMSG_HDRLEN {
        return;
    }
    let capped_len = NLMSG_HDRLEN + 4 + NLMSG_HDRLEN;
    message.truncate(capped_len);
    message[0..4].copy_from_slice(&(capped_len as u32).to_ne_bytes());
    message[6..8].copy_from_slice(&(hdr.flags | NLM_F_CAPPED).to_ne_bytes());
}

/// `netlink_ack` with an extended-ACK message: attach the handler's
/// `NL_SET_ERR_MSG` text as NLMSGERR_ATTR_MSG and flag NLM_F_ACK_TLVS. Linux
/// sends a message only where the handler set one.
pub fn append_extended_ack(message: &mut Vec<u8>, text: &str) {
    let Some(hdr) = parse_hdr(message) else {
        return;
    };
    if hdr.msg_type != NLMSG_ERROR || message.len() < NLMSG_HDRLEN + 4 {
        return;
    }
    let declared_len = hdr.len as usize;
    if declared_len > message.len() {
        return;
    }
    message.truncate(declared_len);
    let mut text = text.as_bytes().to_vec();
    text.push(0);
    push_rtattr(message, NLMSGERR_ATTR_MSG, &text);
    let new_len = message.len() as u32;
    message[0..4].copy_from_slice(&new_len.to_ne_bytes());
    let flags = hdr.flags | NLM_F_ACK_TLVS;
    message[6..8].copy_from_slice(&flags.to_ne_bytes());
}

/// Build kernel-originated multicast notifications for mutations that
/// succeeded in `build_replies_authorized`. The group mask uses the legacy
/// sockaddr_nl bit numbering consumed by `NETLINK_ADD_MEMBERSHIP`.
pub fn successful_mutation_notifications(
    datagram: &[u8],
    replies: &[Vec<u8>],
) -> Vec<(u32, Vec<u8>)> {
    successful_mutation_notifications_in(0, datagram, replies)
}

/// Namespace-aware form of [`successful_mutation_notifications`], which
/// re-derives each notification from its request after the fact (a device
/// created from a `"<kind>%d"` pattern, or deleted, cannot be found again;
/// [`build_replies_and_notifications_in`] builds those from the device). Link
/// notifications are rebuilt from the post-mutation interface state, just as
/// Linux's `rtmsg_ifinfo()` snapshots `struct net_device`; a userspace
/// `RTM_SETLINK` request normally contains only the fields being changed and
/// is not itself a complete `RTM_NEWLINK` notification.
pub fn successful_mutation_notifications_in(
    net_ns_id: u64,
    datagram: &[u8],
    replies: &[Vec<u8>],
) -> Vec<(u32, Vec<u8>)> {
    let mut out = Vec::new();
    let mut offset = 0;
    while offset + NLMSG_HDRLEN <= datagram.len() {
        let Some(hdr) = parse_hdr(&datagram[offset..]) else {
            break;
        };
        let len = hdr.len as usize;
        if len < NLMSG_HDRLEN || offset + len > datagram.len() {
            break;
        }
        // Mirror the walk in `build_replies_with_options_in`: a message
        // without NLM_F_REQUEST, or with no payload, is never applied.
        if !is_mutation(hdr.msg_type) || hdr.flags & NLM_F_REQUEST == 0 || len == NLMSG_HDRLEN {
            offset += nlmsg_align(len);
            continue;
        }
        let failed = replies.iter().any(|reply| {
            let Some(reply_hdr) = parse_hdr(reply) else {
                return false;
            };
            reply_hdr.msg_type == NLMSG_ERROR
                && reply_hdr.seq == hdr.seq
                && reply.len() >= NLMSG_HDRLEN + 4
                && i32::from_ne_bytes(
                    reply[NLMSG_HDRLEN..NLMSG_HDRLEN + 4]
                        .try_into()
                        .unwrap_or([0; 4]),
                ) < 0
        });
        if !failed {
            out.extend(request_notification(
                net_ns_id,
                &datagram[offset..offset + len],
                &hdr,
            ));
        }
        offset += nlmsg_align(len);
    }
    out
}

/// The multicast for one successful mutation `request`, rebuilt from the
/// request (a link mutation from the device it names, found by its ifindex
/// or `IFLA_IFNAME`; an address change completed with the kernel's flags).
fn request_notification(net_ns_id: u64, request: &[u8], hdr: &NlMsgHdr) -> Option<(u32, Vec<u8>)> {
    let family = request.get(NLMSG_HDRLEN).copied().unwrap_or(0);
    let (msg_type, group) = match hdr.msg_type {
        RTM_NEWLINK | RTM_SETLINK => (RTM_NEWLINK, 1),
        RTM_DELLINK => (RTM_DELLINK, 1),
        // The tables of bridges and VXLAN devices tell of their entries themselves.
        RTM_NEWNEIGH | RTM_DELNEIGH if family == dump::AF_BRIDGE => return None,
        // Nobody is told of proxy neighbours.
        RTM_NEWNEIGH | RTM_DELNEIGH if proxy_neigh::is_named(request) => return None,
        RTM_NEWNEIGH | RTM_DELNEIGH => (hdr.msg_type, 1u32 << (3 - 1)),
        // [`crate::ipv6::addrs`] tells of an IPv6 address itself.
        RTM_NEWADDR | RTM_DELADDR if family == AF_INET6 => return None,
        RTM_NEWADDR | RTM_DELADDR => (hdr.msg_type, 1u32 << (5 - 1)),
        // The message about a route is that of the change ([`via_nexthop::event4`],
        // [`ipv6_route_event`]).
        _ => return None,
    };
    let mut message = if matches!(hdr.msg_type, RTM_NEWLINK | RTM_SETLINK) {
        let requested_ifindex = request
            .get(20..24)
            .and_then(|raw| raw.try_into().ok())
            .map(i32::from_ne_bytes)
            .filter(|index| *index > 0)
            .map(|index| index as u32);
        let requested_name = requested_ifname(request).ok().flatten();
        enumerate_in(net_ns_id)
            .0
            .into_iter()
            .find(|link| {
                requested_ifindex == Some(link.ifindex)
                    || requested_name.is_some_and(|name| *name == *link.ifname)
            })
            .map(|link| {
                let mut message = build_newlink(&link, 0, 0, true, 0);
                clear_multipart(&mut message);
                message
            })
            // A successful link mutation names an existing device, so
            // this is only a defensive fallback for inconsistent
            // internal state. Never panic the kernel on user input.
            .unwrap_or_else(|| request.to_vec())
    } else {
        request.to_vec()
    };
    message[4..6].copy_from_slice(&msg_type.to_ne_bytes());
    message[6..8].copy_from_slice(&0u16.to_ne_bytes());
    message[8..12].copy_from_slice(&0u32.to_ne_bytes());
    message[12..16].copy_from_slice(&0u32.to_ne_bytes());
    let declared_len = u32::from_ne_bytes(message[0..4].try_into().unwrap()) as usize;
    message.resize(nlmsg_align(declared_len), 0);
    if matches!(msg_type, RTM_NEWADDR | RTM_DELADDR) {
        complete_addr_notification(&mut message);
        addr4::note_flags(net_ns_id, &mut message);
    }
    Some((group, message))
}

#[path = "netlink_route/addr4.rs"]
pub(crate) mod addr4;
#[path = "netlink_route/addr6.rs"]
mod addr6;
#[path = "netlink_route/addr_groups.rs"]
pub mod addr_groups;
#[path = "netlink_route/addrlabel.rs"]
pub(crate) mod addrlabel;
#[path = "netlink_route/af_spec.rs"]
mod af_spec;
#[path = "netlink_route/bridge.rs"]
pub(crate) mod bridge;
mod cached4;
#[path = "netlink_route/devices.rs"]
mod devices;
#[path = "netlink_route/dump.rs"]
mod dump;
pub(crate) use dump::{fdb_notify, vxlan_fdb_notify, FdbChange, FdbDst};
mod getroute6;
#[path = "netlink_route/inet6_link.rs"]
pub(crate) mod inet6_link;
mod link_limits;
#[path = "netlink_route/link_ops.rs"]
pub mod link_ops;
#[path = "netlink_route/mcaddr4.rs"]
pub mod mcaddr4;
pub(crate) mod mdb;
mod multipath;
#[path = "netlink_route/nduseropt.rs"]
pub(crate) mod nduseropt;
pub(crate) mod neigh_event;
mod neightbl;
pub use neightbl::proc_stat as neigh_proc_stat;
#[path = "netlink_route/netconf.rs"]
pub mod netconf;
#[path = "netlink_route/netconf4.rs"]
pub mod netconf4;
mod next_hop;
mod nexthop;
pub(crate) use nexthop::tell_buckets;
#[path = "netlink_route/nsid.rs"]
pub mod nsid;
mod proxy_neigh;
mod rule;
#[path = "netlink_route/stats.rs"]
pub mod stats;
#[path = "netlink_route/tc.rs"]
mod tc;
mod via_nexthop;

#[cfg(any(test, feature = "kernel-test"))]
#[path = "netlink_route/link_event_tests.rs"]
pub(crate) mod link_event_tests;
#[cfg(any(test, feature = "kernel-test"))]
#[path = "netlink_route/tests.rs"]
mod tests;

#[cfg(any(test, feature = "kernel-test"))]
mod cached4_tests;
#[cfg(any(test, feature = "kernel-test"))]
mod dump_tests;
#[cfg(any(test, feature = "kernel-test"))]
mod metrics_tests;
#[cfg(any(test, feature = "kernel-test"))]
mod multipath_tests;
#[cfg(any(test, feature = "kernel-test"))]
mod neightbl_tests;
#[cfg(any(test, feature = "kernel-test"))]
mod nexthop_resilient_tests;
#[cfg(any(test, feature = "kernel-test"))]
mod nexthop_tests;
#[cfg(any(test, feature = "kernel-test"))]
mod rule_tests;
#[cfg(any(test, feature = "kernel-test"))]
mod via_nexthop_tests;
