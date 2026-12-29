// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Linux-parity `setsockopt` / `getsockopt` for the SOL_SOCKET, SOL_IP and
//! SOL_IPV6 options the generic dispatcher in `socket.rs` does not own, plus
//! the multicast group state those options drive.
//!
//! Every value, errno and check order below is taken from the Linux source:
//!
//! - `net/core/sock.c` — `sk_setsockopt`, `sk_getsockopt`,
//!   `sock_copy_user_timeval`, `sock_set_timeout`, `sock_get_timeout`,
//!   `sock_bindtoindex_locked`, `__sock_set_rcvbuf`.
//! - `net/ipv4/ip_sockglue.c` — `do_ip_setsockopt`, `do_ip_getsockopt`,
//!   `ip_mcast_join_leave`, `ip_ra_control`.
//! - `net/ipv4/igmp.c` — `ip_mc_find_dev`, `__ip_mc_join_group`,
//!   `ip_mc_leave_group`, `ip_mc_sf_allow`.
//! - `net/ipv6/ipv6_sockglue.c` — `do_ipv6_setsockopt`,
//!   `do_ipv6_getsockopt`, `ipv6_mcast_join_leave`, `ip6_ra_control`.
//! - `net/ipv6/mcast.c` — `__ipv6_sock_mc_join`, `ipv6_sock_mc_drop`,
//!   `inet6_mc_check`.
//! - `include/net/ipv6.h` — `ip6_sock_set_addr_preferences`.
//!
//! Lock order: a socket's `options` → [`IP_MC_GROUPS`] / [`IP6_MC_GROUPS`].
//! Nothing takes a socket lock while holding a group table.

use super::*;
use narf_filesystem::procfs::sys_net::{RMEM_MAX, SOCK_MIN_RCVBUF, SOCK_MIN_SNDBUF, WMEM_MAX};
use narf_net::ipv6::tx_headers::TxHeaders;

const SOL_RAW: u32 = 255;
const ICMP_FILTER: u32 = 1;

mod ip;
mod ipv6;
mod sol_socket;
pub(crate) mod udp;

// ── SOL_SOCKET (include/uapi/asm-generic/socket.h) ──────────────────────
pub const SO_DEBUG: u32 = 1;
pub const SO_DONTROUTE: u32 = 5;
pub const SO_OOBINLINE: u32 = 10;
pub const SO_NO_CHECK: u32 = 11;
pub const SO_PRIORITY: u32 = 12;
pub const SO_BSDCOMPAT: u32 = 14;
pub const SO_RCVLOWAT: u32 = 18;
pub const SO_SNDLOWAT: u32 = 19;
pub const SO_RCVTIMEO_OLD: u32 = 20;
pub const SO_SNDTIMEO_OLD: u32 = 21;
pub const SO_DETACH_FILTER: u32 = 27;
pub const SO_PEERNAME: u32 = 28;
pub const SO_PASSSEC: u32 = 34;
pub const SO_MARK: u32 = 36;
pub const SO_RXQ_OVFL: u32 = 40;
pub const SO_WIFI_STATUS: u32 = 41;
pub const SO_PEEK_OFF: u32 = 42;
pub const SO_NOFCS: u32 = 43;
pub const SO_LOCK_FILTER: u32 = 44;
pub const SO_SELECT_ERR_QUEUE: u32 = 45;
pub const SO_BUSY_POLL: u32 = 46;
pub const SO_MAX_PACING_RATE: u32 = 47;
pub const SO_BPF_EXTENSIONS: u32 = 48;
pub const SO_INCOMING_CPU: u32 = 49;
pub const SO_ATTACH_REUSEPORT_CBPF: u32 = 51;
pub const SO_ATTACH_REUSEPORT_EBPF: u32 = 52;
pub const SO_DETACH_REUSEPORT_BPF: u32 = 68;
pub const SO_CNX_ADVICE: u32 = 53;
pub const SO_MEMINFO: u32 = 55;
pub const SO_INCOMING_NAPI_ID: u32 = 56;
pub const SO_COOKIE: u32 = 57;
pub const SO_ZEROCOPY: u32 = 60;
pub const SO_TXTIME: u32 = 61;
pub const SO_BINDTOIFINDEX: u32 = 62;
pub const SO_TIMESTAMPING_OLD: u32 = 37;
pub const SO_TIMESTAMPING_NEW: u32 = 65;
pub const SO_RCVTIMEO_NEW: u32 = 66;
pub const SO_SNDTIMEO_NEW: u32 = 67;
pub const SO_PREFER_BUSY_POLL: u32 = 69;
pub const SO_BUSY_POLL_BUDGET: u32 = 70;
pub const SO_NETNS_COOKIE: u32 = 71;
pub const SO_BUF_LOCK: u32 = 72;
pub const SO_RESERVE_MEM: u32 = 73;
pub const SO_TXREHASH: u32 = 74;
pub const SO_RCVMARK: u32 = 75;
pub const SO_PASSPIDFD: u32 = 76;
pub const SO_RCVPRIORITY: u32 = 82;
pub const SO_PASSRIGHTS: u32 = 83;
pub const SO_INQ: u32 = 84;

// ── SOL_IP (include/uapi/linux/in.h) ────────────────────────────────────
pub const IP_HDRINCL: u32 = 3;
pub const IP_OPTIONS: u32 = 4;
pub const IP_ROUTER_ALERT: u32 = 5;
pub const IP_RECVOPTS: u32 = 6;
pub const IP_RETOPTS: u32 = 7;
pub const IP_PKTOPTIONS: u32 = 9;
pub const IP_MTU_DISCOVER: u32 = 10;
pub const IP_RECVERR: u32 = 11;
pub const IP_RECVTOS: u32 = 13;
pub const IP_FREEBIND: u32 = 15;
pub const IP_IPSEC_POLICY: u32 = 16;
pub const IP_XFRM_POLICY: u32 = 17;
pub const IP_PASSSEC: u32 = 18;
pub const IP_TRANSPARENT: u32 = 19;
pub const IP_RECVORIGDSTADDR: u32 = 20;
pub const IP_MINTTL: u32 = 21;
pub const IP_NODEFRAG: u32 = 22;
pub const IP_CHECKSUM: u32 = 23;
pub const IP_BIND_ADDRESS_NO_PORT: u32 = 24;
pub const IP_RECVFRAGSIZE: u32 = 25;
pub const IP_RECVERR_RFC4884: u32 = 26;
pub const IP_MULTICAST_IF: u32 = 32;
pub const IP_MULTICAST_LOOP: u32 = 34;
pub const IP_ADD_MEMBERSHIP: u32 = 35;
pub const IP_DROP_MEMBERSHIP: u32 = 36;
pub const MCAST_JOIN_GROUP: u32 = 42;
pub const MCAST_LEAVE_GROUP: u32 = 45;
pub const IP_MULTICAST_ALL: u32 = 49;
pub const IP_UNICAST_IF: u32 = 50;
pub const IP_LOCAL_PORT_RANGE: u32 = 51;
pub const IP_PROTOCOL: u32 = 52;
/// `MRT_BASE ..= MRT_MAX` (`include/uapi/linux/mroute.h`).
const MRT_BASE: u32 = 200;
const MRT_MAX: u32 = 212;
const IP_PMTUDISC_WANT: i32 = 1;
const IP_PMTUDISC_OMIT: i32 = 5;
const IPPROTO_IGMP: u32 = 2;

// ── SOL_IPV6 (include/uapi/linux/in6.h) ─────────────────────────────────
pub const IPV6_2292PKTINFO: u32 = 2;
pub const IPV6_2292HOPOPTS: u32 = 3;
pub const IPV6_2292DSTOPTS: u32 = 4;
pub const IPV6_2292RTHDR: u32 = 5;
pub const IPV6_2292PKTOPTIONS: u32 = 6;
pub const IPV6_2292HOPLIMIT: u32 = 8;
pub const IPV6_FLOWINFO: u32 = 11;
pub const IPV6_MULTICAST_IF: u32 = 17;
pub const IPV6_MULTICAST_HOPS: u32 = 18;
pub const IPV6_MULTICAST_LOOP: u32 = 19;
pub const IPV6_ADD_MEMBERSHIP: u32 = 20;
pub const IPV6_DROP_MEMBERSHIP: u32 = 21;
pub const IPV6_ROUTER_ALERT: u32 = 22;
pub const IPV6_MULTICAST_ALL: u32 = 29;
pub const IPV6_ROUTER_ALERT_ISOLATE: u32 = 30;
pub const IPV6_RECVERR_RFC4884: u32 = 31;
pub const IPV6_FLOWINFO_SEND: u32 = 33;
pub const IPV6_IPSEC_POLICY: u32 = 34;
pub const IPV6_XFRM_POLICY: u32 = 35;
pub const IPV6_RECVHOPOPTS: u32 = 53;
pub const IPV6_HOPOPTS: u32 = 54;
pub const IPV6_RTHDRDSTOPTS: u32 = 55;
pub const IPV6_RECVRTHDR: u32 = 56;
pub const IPV6_RTHDR: u32 = 57;
pub const IPV6_RECVDSTOPTS: u32 = 58;
pub const IPV6_DSTOPTS: u32 = 59;
pub const IPV6_RECVPATHMTU: u32 = 60;
pub const IPV6_PATHMTU: u32 = 61;
pub const IPV6_RECVTCLASS: u32 = 66;
pub const IPV6_TCLASS: u32 = 67;
pub const IPV6_AUTOFLOWLABEL: u32 = 70;
pub const IPV6_ADDR_PREFERENCES: u32 = 72;
pub const IPV6_MINHOPCOUNT: u32 = 73;
pub const IPV6_RECVORIGDSTADDR: u32 = 74;
pub const IPV6_TRANSPARENT: u32 = 75;
pub const IPV6_UNICAST_IF: u32 = 76;
pub const IPV6_RECVFRAGSIZE: u32 = 77;
pub const IPV6_FREEBIND: u32 = 78;

pub const IPPROTO_ICMPV6: u32 = 58;
pub const ICMP6_FILTER: u32 = 1;
const IPV6_MIN_MTU: i32 = 1280;
/// `IPV6_DEFAULT_MCASTHOPS` (`include/net/ipv6.h`).
const IPV6_DEFAULT_MCASTHOPS: i32 = 1;
const IPV6_PMTUDISC_OMIT: i32 = 5;

/// `IPV6_PREFER_SRC_*` (`include/uapi/linux/in6.h`).
const PREFER_SRC_TMP: u32 = 0x0001;
const PREFER_SRC_PUBLIC: u32 = 0x0002;
const PREFER_SRC_COA: u32 = 0x0004;
const PREFER_SRC_CGA: u32 = 0x0008;
const PREFER_SRC_PUBTMP_DEFAULT: u32 = 0x0100;
const PREFER_SRC_HOME: u32 = 0x0400;
const PREFER_SRC_NONCGA: u32 = 0x0800;
const PREFER_SRC_MASK: u32 = PREFER_SRC_TMP
    | PREFER_SRC_PUBLIC
    | PREFER_SRC_PUBTMP_DEFAULT
    | PREFER_SRC_COA
    | PREFER_SRC_HOME
    | PREFER_SRC_CGA
    | PREFER_SRC_NONCGA;

/// The CONFIG_HZ sockopt timeouts are rounded to. NARF models HZ=100, the
/// same value `sched_rr_get_interval` uses (see `sched_policy.inc.rs`).
const SOCK_HZ: i64 = 100;
const USEC_PER_SEC: i64 = 1_000_000;
/// `MAX_SCHEDULE_TIMEOUT / HZ - 1`: a larger tv_sec means "forever".
const TIMEO_MAX_SEC: i64 = i64::MAX / SOCK_HZ - 1;
/// `sysctl_igmp_max_memberships` default.
const IGMP_MAX_MEMBERSHIPS: usize = 20;
/// `sizeof(struct group_req)` on LP64: u32 + pad + sockaddr_storage.
const GROUP_REQ_LEN: usize = 136;
/// `SOCK_BUF_LOCK_MASK` (`SOCK_SNDBUF_LOCK | SOCK_RCVBUF_LOCK`).
const SOCK_BUF_LOCK_MASK: i32 = SOCK_SNDBUF_LOCK | SOCK_RCVBUF_LOCK;
/// `sk_userlocks` bits a user-set SO_SNDBUF / SO_RCVBUF raise.
const SOCK_SNDBUF_LOCK: i32 = 1;
const SOCK_RCVBUF_LOCK: i32 = 2;
/// `SKF_AD_MAX` (`include/uapi/linux/filter.h`) — `bpf_tell_extensions()`.
const SKF_AD_MAX: i32 = 64;
/// `SK_MEMINFO_VARS` (`include/uapi/linux/sock_diag.h`).
const SK_MEMINFO_VARS: usize = 9;
/// `SOCK_TXREHASH_DEFAULT`: what `net.core.txrehash` says.
const SOCK_TXREHASH_DEFAULT: u8 = 255;
/// `SOCK_TXREHASH_ENABLED`, of a socket that `net.core.txrehash` is not asked for.
const SOCK_TXREHASH_ENABLED: u8 = 1;

/// One `struct ip_mc_socklist` entry.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IpMcMembership {
    pub group: u32,
    pub ifindex: u32,
    pub addr: u32,
}

/// One `struct ipv6_mc_socklist` entry.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Ip6McMembership {
    pub group: [u8; 16],
    pub ifindex: u32,
}

/// Option state beyond what `SockOptions` already models. Defaults are
/// Linux's (`sock_init_data_uid`, `inet_create`, `inet6_create`).
#[derive(Clone, Debug)]
pub struct SockOptExt {
    /// `sk_rcvtimeo` / `sk_sndtimeo` in jiffies; `None` is
    /// MAX_SCHEDULE_TIMEOUT (block forever).
    pub rcvtimeo: Option<u64>,
    pub sndtimeo: Option<u64>,
    pub debug: bool,
    pub dontroute: bool,
    pub oobinline: bool,
    pub no_check: bool,
    pub priority: u32,
    pub rcvlowat: i32,
    pub mark: u32,
    pub rcvmark: bool,
    pub rcvpriority: bool,
    pub rxq_ovfl: bool,
    pub wifi_status: bool,
    pub nofcs: bool,
    pub select_err_queue: bool,
    pub filter_locked: bool,
    pub busy_poll: u32,
    pub prefer_busy_poll: bool,
    pub busy_poll_budget: u32,
    pub max_pacing_rate: u64,
    pub incoming_cpu: i32,
    pub txrehash: u8,
    pub buf_lock: i32,
    pub reserve_mem: i32,
    pub passsec: bool,
    pub passpidfd: bool,
    pub passrights: bool,
    pub unix_inq: bool,
    pub cookie: u64,
    pub txtime_enabled: bool,
    pub txtime_clockid: i32,
    pub txtime_flags: u32,
    // SOL_IP
    pub ip_recvtos: bool,
    pub ip_recvopts: bool,
    pub ip_retopts: bool,
    pub ip_passsec: bool,
    pub ip_origdstaddr: bool,
    pub ip_recvfragsize: bool,
    pub ip_recverr: bool,
    pub ip_recverr_rfc4884: bool,
    pub ip_hdrincl: bool,
    pub ip_nodefrag: bool,
    pub ip_bind_address_no_port: bool,
    pub ip_transparent: bool,
    pub ip_router_alert: bool,
    pub ip_checksum: bool,
    pub ip_minttl: i32,
    pub ip_pmtudisc: i32,
    pub ip_local_port_range: u32,
    pub ip_mc_loop: bool,
    pub ip_mc_all: bool,
    pub ip_mc_index: u32,
    pub ip_mc_addr: u32,
    pub ip_uc_index: u32,
    /// `inet->inet_opt`.
    pub ip_options: Option<Arc<narf_net::ip_options::IpOptions>>,
    pub ip_mc_list: Vec<IpMcMembership>,
    // SOL_IPV6
    pub ipv6_mc_loop: bool,
    pub ipv6_mc_all: bool,
    pub ipv6_mcast_hops: i32,
    pub ipv6_mcast_oif: u32,
    pub ipv6_ucast_oif: u32,
    pub ipv6_tclass: i32,
    pub ipv6_2292pktinfo: bool,
    pub ipv6_2292hoplimit: bool,
    pub ipv6_recvrthdr: bool,
    pub ipv6_2292rthdr: bool,
    pub ipv6_recvhopopts: bool,
    pub ipv6_2292hopopts: bool,
    pub ipv6_recvdstopts: bool,
    pub ipv6_2292dstopts: bool,
    pub ipv6_recvtclass: bool,
    pub ipv6_flowinfo: bool,
    pub ipv6_recvpathmtu: bool,
    /// `np->rxpmtu`.
    pub ipv6_rxpmtu: Option<super::pmtu::Ip6MtuInfo>,
    pub ipv6_recvorigdstaddr: bool,
    pub ipv6_recvfragsize: bool,
    pub ipv6_flowinfo_send: bool,
    /// `None` until IPV6_AUTOFLOWLABEL is set (`AUTOFLOWLABEL_SET`).
    pub ipv6_autoflowlabel: Option<bool>,
    /// `np->repflow`: the connections that the socket accepts have the flow label of their
    /// SYN. `net.ipv6.flowlabel_reflect` says what a new socket starts with.
    pub ipv6_repflow: bool,
    pub ipv6_minhopcount: i32,
    pub ipv6_router_alert: bool,
    /// `HDRINCL` and `raw6_sk(sk)->offset` (below 0 without a checksum) of a raw socket,
    /// if they were set ([`super::raw6_options`]).
    pub ipv6_hdrincl: Option<bool>,
    pub ipv6_checksum: Option<i32>,
    pub ipv6_router_alert_isolate: bool,
    pub ipv6_recverr_rfc4884: bool,
    pub ipv6_srcprefs: u32,
    pub ipv6_sticky_pktinfo: ([u8; 16], u32),
    /// `np->opt`: the extension headers of every packet (`IPV6_HOPOPTS` and so on).
    pub ipv6_headers: Option<Arc<TxHeaders>>,
    /// `np->flow_label`: that of the address which the socket is connected to.
    pub ipv6_flow_label: u32,
    pub ipv6_mc_list: Vec<Ip6McMembership>,
    // SOL_UDP
    /// `up->gso_size` (`UDP_SEGMENT`): the default GSO size of every send.
    pub udp_gso_size: u16,
    /// `GRO_ENABLED` / `ACCEPT_L4` (`UDP_GRO`).
    pub udp_gro: bool,
    /// `UDP_NO_CHECK6_TX`.
    pub udp_no_check6_tx: bool,
    /// `UDP_NO_CHECK6_RX`: accept zero-checksum IPv6 UDP.
    pub udp_no_check6_rx: bool,
    /// `UDP_CORK`: accumulate sends into one datagram (#4093).
    pub udp_cork: bool,
    /// Corked payload awaiting flush (MSG_MORE / UDP_CORK).
    pub udp_cork_buf: Vec<u8>,
    /// Destination captured by the first corked send.
    pub udp_cork_addr: Option<SockAddr>,
    /// Re-entry guard while flushing a corked datagram.
    pub udp_cork_flushing: bool,
}

impl Default for SockOptExt {
    fn default() -> Self {
        Self {
            rcvtimeo: None,
            sndtimeo: None,
            debug: false,
            dontroute: false,
            oobinline: false,
            no_check: false,
            priority: 0,
            rcvlowat: 1,
            mark: 0,
            rcvmark: false,
            rcvpriority: false,
            rxq_ovfl: false,
            wifi_status: false,
            nofcs: false,
            select_err_queue: false,
            filter_locked: false,
            busy_poll: 0,
            prefer_busy_poll: false,
            busy_poll_budget: 0,
            max_pacing_rate: u64::MAX,
            incoming_cpu: -1,
            txrehash: SOCK_TXREHASH_ENABLED,
            buf_lock: 0,
            reserve_mem: 0,
            passsec: false,
            passpidfd: false,
            passrights: true,
            unix_inq: false,
            cookie: 0,
            txtime_enabled: false,
            txtime_clockid: 0,
            txtime_flags: 0,
            ip_recvtos: false,
            ip_recvopts: false,
            ip_retopts: false,
            ip_passsec: false,
            ip_origdstaddr: false,
            ip_recvfragsize: false,
            ip_recverr: false,
            ip_recverr_rfc4884: false,
            ip_hdrincl: false,
            ip_nodefrag: false,
            ip_bind_address_no_port: false,
            ip_transparent: false,
            ip_router_alert: false,
            ip_checksum: false,
            ip_minttl: 0,
            ip_pmtudisc: IP_PMTUDISC_WANT,
            ip_local_port_range: 0,
            ip_mc_loop: true,
            ip_mc_all: true,
            ip_mc_index: 0,
            ip_mc_addr: 0,
            ip_uc_index: 0,
            ip_options: None,
            ip_mc_list: Vec::new(),
            ipv6_mc_loop: true,
            ipv6_mc_all: true,
            ipv6_mcast_hops: IPV6_DEFAULT_MCASTHOPS,
            ipv6_mcast_oif: 0,
            ipv6_ucast_oif: 0,
            ipv6_tclass: 0,
            ipv6_2292pktinfo: false,
            ipv6_2292hoplimit: false,
            ipv6_recvrthdr: false,
            ipv6_2292rthdr: false,
            ipv6_recvhopopts: false,
            ipv6_2292hopopts: false,
            ipv6_recvdstopts: false,
            ipv6_2292dstopts: false,
            ipv6_recvtclass: false,
            ipv6_flowinfo: false,
            ipv6_recvpathmtu: false,
            ipv6_rxpmtu: None,
            ipv6_recvorigdstaddr: false,
            ipv6_recvfragsize: false,
            ipv6_flowinfo_send: false,
            ipv6_autoflowlabel: None,
            ipv6_repflow: false,
            ipv6_minhopcount: 0,
            ipv6_router_alert: false,
            ipv6_hdrincl: None,
            ipv6_checksum: None,
            ipv6_router_alert_isolate: false,
            ipv6_recverr_rfc4884: false,
            ipv6_srcprefs: 0,
            ipv6_sticky_pktinfo: ([0; 16], 0),
            ipv6_headers: None,
            ipv6_flow_label: 0,
            ipv6_mc_list: Vec::new(),
            udp_gso_size: 0,
            udp_gro: false,
            udp_no_check6_tx: false,
            udp_no_check6_rx: false,
            udp_cork: false,
            udp_cork_buf: Vec::new(),
            udp_cork_addr: None,
            udp_cork_flushing: false,
        }
    }
}

// ── Host multicast membership (`in_device->mc_list` / `inet6_dev->mc_list`) ──

/// Per-(netns, ifindex, group) join count: the device-level membership
/// `____ip_mc_inc_group` / `ip_mc_dec_group` maintain, for as long as the device is
/// there ([`mc_netdev_event`]). A group is "joined on the device" while any socket
/// holds a membership there.
type McGroupTable<G> = IrqSafeSpinLock<BTreeMap<(u64, u32, G), u32>>;
static IP_MC_GROUPS: McGroupTable<u32> = IrqSafeSpinLock::new(BTreeMap::new());
static IP6_MC_GROUPS: McGroupTable<[u8; 16]> = IrqSafeSpinLock::new(BTreeMap::new());

// Snapshot the device join counts under their lock, then combine them with
// the implicit memberships that host_joined_v4/v6 use on each interface.
fn multicast_groups<G: Ord + Copy>(
    ns: u64,
    joined: &McGroupTable<G>,
    implicit: &[G],
) -> Vec<(u32, String, G, u32)> {
    let mut groups: BTreeMap<(u32, G), u32> = joined
        .lock()
        .iter()
        .filter(|((owner, _, _), _)| *owner == ns)
        .map(|(&(_, index, group), &users)| ((index, group), users))
        .collect();
    let mut devices: BTreeMap<u32, Arc<str>> = narf_net::iface::snapshot_all_in(ns)
        .into_iter()
        .map(|iface| (iface.ifindex, iface.ifname))
        .collect();
    if let Some(lo) = ifindex_ifname(ns, LOOPBACK_IFINDEX) {
        devices.insert(LOOPBACK_IFINDEX, lo);
    }
    for &index in devices.keys() {
        for &group in implicit {
            *groups.entry((index, group)).or_default() += 1;
        }
    }
    groups
        .into_iter()
        .filter_map(|((index, group), users)| {
            Some((index, String::from(&**devices.get(&index)?), group, users))
        })
        .collect()
}

pub fn igmp_snapshot_in(ns: u64) -> Vec<narf_filesystem::procfs::net::IgmpSnapshot> {
    multicast_groups(ns, &IP_MC_GROUPS, &[IGMP_ALL_HOSTS])
        .into_iter()
        .map(
            |(ifindex, iface, group, users)| narf_filesystem::procfs::net::IgmpSnapshot {
                ifindex,
                iface,
                group: group.to_be_bytes(),
                users,
                timer: 0,
                reporter: 0,
            },
        )
        .collect()
}

/// `igmp6_mc_seq_show`: the groups of the sockets on each device, and those that it is in
/// by itself.
pub fn igmp6_snapshot_in(ns: u64) -> Vec<narf_filesystem::procfs::net::Igmp6Snapshot> {
    use narf_net::ipv6::mcast;
    let mut devices: Vec<(u32, String)> = narf_net::iface::snapshot_all_in(ns)
        .into_iter()
        .map(|dev| (dev.ifindex, dev.name))
        .filter(|(ifindex, _)| *ifindex != LOOPBACK_IFINDEX)
        .collect();
    devices.push((LOOPBACK_IFINDEX, String::from("lo")));
    devices.sort_unstable();
    let mut out = Vec::new();
    for (ifindex, name) in devices {
        let mut groups = mcast::own_groups(ns, &name);
        let last = (ns, ifindex, [0xff; 16]);
        for ((.., group), users) in IP6_MC_GROUPS.lock().range((ns, ifindex, [0; 16])..=last) {
            *groups.entry(*group).or_default() += users;
        }
        let Some(iface) = ifindex_ifname(ns, ifindex) else {
            continue;
        };
        let shown =
            groups.into_iter().map(
                |(group, users)| narf_filesystem::procfs::net::Igmp6Snapshot {
                    ifindex,
                    iface: String::from(&*iface),
                    group,
                    users,
                    flags: mcast::flags(&group),
                    timer: 0,
                },
            );
        out.extend(shown);
    }
    out
}

/// Source of `sock_gen_cookie` values.
static NEXT_SOCK_COOKIE: AtomicU64 = AtomicU64::new(1);

/// Loopback's fixed ifindex.
pub(super) const LOOPBACK_IFINDEX: u32 = 1;
/// 224.0.0.1 (all-hosts): every IPv4 device joins it at bring-up
/// (`ip_mc_up` → `ip_mc_inc_group(IGMP_ALL_HOSTS)`).
const IGMP_ALL_HOSTS: u32 = 0xE000_0001;

pub(super) fn is_multicast_v4(addr: u32) -> bool {
    addr >> 28 == 0xE
}

pub(super) fn is_multicast_v6(addr: &[u8; 16]) -> bool {
    addr[0] == 0xff
}

/// Is `group` joined on device `ifindex` in `ns` (`ip_check_mc_rcv`'s
/// membership half)?
pub(super) fn host_joined_v4(ns: u64, ifindex: u32, group: u32) -> bool {
    group == IGMP_ALL_HOSTS || IP_MC_GROUPS.lock().contains_key(&(ns, ifindex, group))
}

/// `ipv6_chk_mcast_addr`: the all-nodes groups are joined on every device, and others by
/// what it is.
pub(super) fn host_joined_v6(ns: u64, ifindex: u32, group: &[u8; 16]) -> bool {
    let all_nodes = group[2..15] == [0; 13] && group[15] == 1 && matches!(group[1], 1 | 2);
    all_nodes
        || IP6_MC_GROUPS.lock().contains_key(&(ns, ifindex, *group))
        || ifindex_name(ns, ifindex)
            .is_some_and(|name| narf_net::ipv6::mcast::own_groups(ns, &name).contains_key(group))
}

/// `ip_mc_destroy_dev` / `ipv6_mc_destroy_dev`: a device that ends or moves to
/// another network namespace has no groups any more, and another one may have its
/// number next.
fn mc_netdev_event(event: u32, info: &narf_net::netdev_notifier::NetdevNotifierInfo<'_>) -> i32 {
    if event == narf_net::netdev_notifier::NETDEV_UNREGISTER {
        let gone = (info.dev.net_ns_id, info.dev.ifindex);
        let stays = |ns: u64, ifindex: u32| (ns, ifindex) != gone;
        IP_MC_GROUPS.lock().retain(|key, _| stays(key.0, key.1));
        IP6_MC_GROUPS.lock().retain(|key, _| stays(key.0, key.1));
    }
    narf_net::netdev_notifier::NOTIFY_DONE
}

/// `register_netdevice_notifier(&ip_netdev_notifier)` (`devinet_init`) for the
/// groups, done with the first one that is joined.
fn mc_ensure_notifier() {
    static NOTIFIER: narf_net::netdev_notifier::NotifierBlock =
        narf_net::netdev_notifier::NotifierBlock {
            notifier_call: mc_netdev_event,
            priority: 0,
        };
    static REGISTERED: AtomicBool = AtomicBool::new(false);
    if !REGISTERED.swap(true, Ordering::AcqRel) {
        let _ = narf_net::netdev_notifier::register_netdevice_notifier(&NOTIFIER);
    }
}

fn mc_inc_v4(ns: u64, ifindex: u32, group: u32) {
    mc_ensure_notifier();
    *IP_MC_GROUPS.lock().entry((ns, ifindex, group)).or_insert(0) += 1;
}

fn mc_dec_v4(ns: u64, ifindex: u32, group: u32) {
    let mut g = IP_MC_GROUPS.lock();
    if let Some(n) = g.get_mut(&(ns, ifindex, group)) {
        *n -= 1;
        if *n == 0 {
            g.remove(&(ns, ifindex, group));
        }
    }
}

fn mc_inc_v6(ns: u64, ifindex: u32, group: [u8; 16]) {
    mc_ensure_notifier();
    *IP6_MC_GROUPS
        .lock()
        .entry((ns, ifindex, group))
        .or_insert(0) += 1;
}

fn mc_dec_v6(ns: u64, ifindex: u32, group: [u8; 16]) {
    let mut g = IP6_MC_GROUPS.lock();
    if let Some(n) = g.get_mut(&(ns, ifindex, group)) {
        *n -= 1;
        if *n == 0 {
            g.remove(&(ns, ifindex, group));
        }
    }
}

// ── Device lookups by a number of the socket's network namespace ──

/// `dev_get_by_index` in `ns`.
pub(super) fn ifindex_exists(ns: u64, ifindex: u32) -> bool {
    ifindex == LOOPBACK_IFINDEX || narf_net::iface::by_index_in(ns, ifindex).is_some()
}

/// The device that programs in `ns` call `name` (`dev_get_by_name_rcu`). The
/// loopback device is there before it is registered.
pub(super) fn ifindex_by_ifname(ns: u64, name: &str) -> Option<u32> {
    if let Some(dev) = narf_net::iface::dev_get_by_name(ns, name) {
        return Some(dev.ifindex);
    }
    let early = || narf_net::iface::by_index_in(ns, LOOPBACK_IFINDEX).is_none();
    (name == "lo" && early()).then_some(LOOPBACK_IFINDEX)
}

/// The name that programs in `ns` see for device `ifindex` (`netdev_get_name`).
pub(super) fn ifindex_ifname(ns: u64, ifindex: u32) -> Option<Arc<str>> {
    match narf_net::iface::by_index_in(ns, ifindex) {
        Some(dev) => Some(dev.ifname),
        None => (ifindex == LOOPBACK_IFINDEX).then(|| Arc::from("lo")),
    }
}

/// The kernel's own name of device `ifindex`.
pub(super) fn ifindex_name(ns: u64, ifindex: u32) -> Option<String> {
    if ifindex == LOOPBACK_IFINDEX {
        return Some(String::from("lo"));
    }
    narf_net::iface::by_index_in(ns, ifindex).map(|dev| dev.name)
}

/// `__ip_dev_find(net, addr, devref)`: the device owning local address
/// `addr` (host order). With `fib`, any address the local table routes to
/// the host (all of 127/8) resolves; without it only an assigned address.
fn ip_dev_find(ns: u64, addr: u32, fib: bool) -> Option<u32> {
    if addr == 0x7F00_0001 || (fib && addr >> 24 == 127) {
        return Some(LOOPBACK_IFINDEX);
    }
    narf_net::iface::snapshot_all_in(ns)
        .into_iter()
        .find(|i| i.ipv4 == addr.to_be_bytes())
        .and_then(|i| narf_net::iface::ifindex_of(&i.name))
}

/// `ip_route_output` for a multicast group: its egress device, or `None`
/// when nothing routes it.
fn route_dev_v4(ns: u64, group: u32) -> Option<u32> {
    narf_net::iface::for_dst_in(ns, group.to_be_bytes())
        .and_then(|i| narf_net::iface::ifindex_of(&i.name))
}

/// `rt6_lookup` for a multicast group with no interface: the first device
/// carrying the `ff00::/8` local-table route, i.e. the first NIC (lo has
/// none).
fn route_dev_v6(ns: u64) -> Option<u32> {
    narf_net::iface::primary_in(ns).and_then(|i| narf_net::iface::ifindex_of(&i.name))
}

/// `ip_mc_find_dev`: fills `ifindex` in on success.
fn ip_mc_find_dev(ns: u64, group: u32, addr: u32, ifindex: &mut u32) -> bool {
    if *ifindex != 0 {
        return ifindex_exists(ns, *ifindex);
    }
    let dev = if addr != 0 {
        match ip_dev_find(ns, addr, false) {
            Some(d) => Some(d),
            None => return false,
        }
    } else {
        route_dev_v4(ns, group)
    };
    match dev {
        Some(d) => {
            *ifindex = d;
            true
        }
        None => false,
    }
}

// ── Value decoding ──

/// `do_ip_setsockopt`'s int read: a full int when `optlen >= 4`, a single
/// unsigned byte when `optlen >= 1`, and 0 for an empty optval.
fn ip_val(v: &[u8]) -> i32 {
    if v.len() >= 4 {
        i32::from_ne_bytes([v[0], v[1], v[2], v[3]])
    } else {
        v.first().map_or(0, |b| i32::from(*b))
    }
}

/// `do_ipv6_setsockopt`'s int read: a full int, else 0.
fn ip6_val(v: &[u8]) -> i32 {
    if v.len() >= 4 {
        i32::from_ne_bytes([v[0], v[1], v[2], v[3]])
    } else {
        0
    }
}

fn read_u32_at(v: &[u8], off: usize) -> u32 {
    u32::from_ne_bytes([v[off], v[off + 1], v[off + 2], v[off + 3]])
}

fn read_be_u32_at(v: &[u8], off: usize) -> u32 {
    u32::from_be_bytes([v[off], v[off + 1], v[off + 2], v[off + 3]])
}

fn read_in6_at(v: &[u8], off: usize) -> [u8; 16] {
    let mut a = [0u8; 16];
    a.copy_from_slice(&v[off..off + 16]);
    a
}

const fn errno_err(e: i64) -> SocketOpResult {
    SocketOpResult::Err(SockError::Stack(e as i32))
}

const OK: SocketOpResult = SocketOpResult::Ok(0);
const EINVAL_R: SocketOpResult = SocketOpResult::Err(SockError::InvalidArg);
const ENOPROTOOPT_R: SocketOpResult = SocketOpResult::Err(SockError::NoProtoOpt);
const EOPNOTSUPP_R: SocketOpResult = SocketOpResult::Err(SockError::NotSupported);
const EPERM_R: SocketOpResult = SocketOpResult::Err(SockError::PermDenied);

fn capable(cap: u32) -> bool {
    crate::handlers::task_capable(crate::handlers::current_task_id(), cap)
}

fn net_raw_or_admin() -> bool {
    capable(crate::handlers::CAP_NET_RAW) || capable(crate::handlers::CAP_NET_ADMIN)
}

// ── Timeouts ──

/// `sock_copy_user_timeval` + `sock_set_timeout`. Both layouts are 16 bytes
/// on LP64 (`struct __kernel_old_timeval` and `__kernel_sock_timeval`).
fn sock_set_timeout(v: &[u8]) -> Result<Option<u64>, SockError> {
    if v.len() < 16 {
        return Err(SockError::InvalidArg);
    }
    let sec = i64::from_ne_bytes(v[0..8].try_into().unwrap_or([0; 8]));
    let usec = i64::from_ne_bytes(v[8..16].try_into().unwrap_or([0; 8]));
    if !(0..USEC_PER_SEC).contains(&usec) {
        return Err(SockError::Stack(errno::EDOM as i32));
    }
    if sec < 0 {
        return Ok(Some(0));
    }
    if (sec != 0 || usec != 0) && sec < TIMEO_MAX_SEC {
        let per_jiffy = USEC_PER_SEC / SOCK_HZ;
        let jiffies = sec * SOCK_HZ + (usec + per_jiffy - 1) / per_jiffy;
        return Ok(Some(jiffies as u64));
    }
    Ok(None)
}

/// `sock_get_timeout`: `{0, 0}` for MAX_SCHEDULE_TIMEOUT.
fn sock_get_timeout(t: Option<u64>) -> [u8; 16] {
    let (sec, usec) = match t {
        None => (0i64, 0i64),
        Some(j) => {
            let j = j as i64;
            (j / SOCK_HZ, (j % SOCK_HZ) * USEC_PER_SEC / SOCK_HZ)
        }
    };
    let mut b = [0u8; 16];
    b[..8].copy_from_slice(&sec.to_ne_bytes());
    b[8..].copy_from_slice(&usec.to_ne_bytes());
    b
}

/// A socket wait bound in nanoseconds: `None` = forever, `Some(0)` = do not
/// wait (`sock_rcvtimeo` / `sock_sndtimeo`).
pub fn timeo_ns(t: Option<u64>) -> Option<u64> {
    t.map(|j| j.saturating_mul(1_000_000_000 / SOCK_HZ as u64))
}

// ── getsockopt copy helpers ──

fn put_bytes(buf: &mut [u8], v: &[u8]) -> SocketOpResult {
    let n = core::cmp::min(buf.len(), v.len());
    buf[..n].copy_from_slice(&v[..n]);
    SocketOpResult::OptValue { n }
}

fn put_int(buf: &mut [u8], v: i32) -> SocketOpResult {
    put_bytes(buf, &v.to_ne_bytes())
}

/// `do_ip_getsockopt` copyval: a short buffer takes one byte when the value
/// fits in an unsigned char.
fn ip_copyval(buf: &mut [u8], v: i32) -> SocketOpResult {
    if !buf.is_empty() && buf.len() < 4 && (0..=255).contains(&v) {
        buf[0] = v as u8;
        return SocketOpResult::OptValue { n: 1 };
    }
    put_int(buf, v)
}

impl SocketFile {
    /// `sk_may_scm_recv`.
    fn may_scm_recv(&self) -> bool {
        matches!(self.domain, AF_UNIX | AF_NETLINK)
    }

    /// Does the socket's `proto_ops` have `set_peek_off` (unix, inet stream,
    /// inet dgram)?
    fn has_peek_off(&self) -> bool {
        self.domain == AF_UNIX
            || (matches!(self.domain, AF_INET | AF_INET6)
                && matches!(self.kind, SOCK_STREAM | SOCK_DGRAM))
    }

    fn is_tcp(&self) -> bool {
        matches!(self.domain, AF_INET | AF_INET6) && self.kind == SOCK_STREAM
    }

    /// The current `SO_RCVTIMEO` in jiffies (`None` = forever).
    pub fn rcvtimeo(&self) -> Option<u64> {
        self.options.lock().ext.rcvtimeo
    }

    /// `sk_rcvlowat`: the receive low-water mark `SO_RCVLOWAT` set
    /// (Linux `sock_rcvlowat` without MSG_WAITALL). Always >= 1.
    pub fn rcvlowat(&self) -> usize {
        self.options.lock().ext.rcvlowat.max(1) as usize
    }

    /// The current `SO_SNDTIMEO` in jiffies (`None` = forever).
    pub fn sndtimeo(&self) -> Option<u64> {
        self.options.lock().ext.sndtimeo
    }

    /// `ip_mc_drop_socket` / `ipv6_sock_mc_close`: leave every group on
    /// close.
    pub(super) fn release_multicast(&self) {
        let ns = self.net_ns_id();
        let mut guard = self.options.lock();
        for m in core::mem::take(&mut guard.ext.ip_mc_list) {
            mc_dec_v4(ns, m.ifindex, m.group);
        }
        for m in core::mem::take(&mut guard.ext.ipv6_mc_list) {
            mc_dec_v6(ns, m.ifindex, m.group);
        }
    }

    /// Options this module owns. `None` hands the option back to the
    /// generic dispatcher. SOL_SOCKET options arrive with `optlen >= 4`
    /// already enforced (`sk_setsockopt`).
    pub(super) fn sockopt_set_ext(
        &self,
        level: u32,
        name: u32,
        value: &[u8],
    ) -> Option<SocketOpResult> {
        match level {
            SOL_SOCKET => self.sol_socket_set(name, value),
            SOL_RAW if self.domain == AF_INET && self.kind == SOCK_RAW => {
                Some(self.icmp_filter_set(name, value))
            }
            SOL_RAW if self.domain == AF_INET6 && self.kind == SOCK_RAW => {
                Some(self.raw6_set(level, name, value))
            }
            IPPROTO_IPV6
                if self.domain == AF_INET6
                    && self.kind == SOCK_RAW
                    && raw6_options::is_one(name) =>
            {
                Some(self.raw6_set(level, name, value))
            }
            IPPROTO_IP if self.ip_level_applies() => self.ip_set(name, value),
            IPPROTO_IP if self.domain == AF_INET6 => Some(ENOPROTOOPT_R),
            IPPROTO_IPV6 if self.domain == AF_INET6 => self.ipv6_set(name, value),
            IPPROTO_ICMPV6 if self.domain == AF_INET6 && self.kind == SOCK_RAW => {
                self.icmp6_set(name, value)
            }
            IPPROTO_UDP if self.is_udp() => Some(self.udp_set(name, value)),
            _ => None,
        }
    }

    /// `ipv6_setsockopt` / `ipv6_getsockopt` forward SOL_IP to the IPv4
    /// handler for every AF_INET6 socket but SOCK_RAW.
    fn ip_level_applies(&self) -> bool {
        self.domain == AF_INET || (self.domain == AF_INET6 && self.kind != SOCK_RAW)
    }

    pub(super) fn sockopt_get_ext(
        &self,
        level: u32,
        name: u32,
        buf: &mut [u8],
    ) -> Option<SocketOpResult> {
        match level {
            SOL_SOCKET => self.sol_socket_get(name, buf),
            SOL_RAW if self.domain == AF_INET && self.kind == SOCK_RAW => {
                Some(self.icmp_filter_get(name, buf))
            }
            SOL_RAW | IPPROTO_IPV6
                if self.domain == AF_INET6
                    && self.kind == SOCK_RAW
                    && (level == SOL_RAW || raw6_options::is_one(name)) =>
            {
                Some(self.raw6_get(name, buf))
            }
            IPPROTO_IP if self.ip_level_applies() => self.ip_get(name, buf),
            IPPROTO_IPV6 if self.domain == AF_INET6 => self.ipv6_get(name, buf),
            IPPROTO_ICMPV6 if self.domain == AF_INET6 && self.kind == SOCK_RAW => {
                self.icmp6_get(name, buf)
            }
            IPPROTO_UDP if self.is_udp() => Some(self.udp_get(name, buf)),
            _ => None,
        }
    }

    fn icmp_filter_set(&self, name: u32, bytes: &[u8]) -> SocketOpResult {
        if name != ICMP_FILTER {
            return ENOPROTOOPT_R;
        }
        let mut state = self.state.lock();
        let SocketState::InetRaw {
            protocol: IPPROTO_ICMP,
            icmp_filter,
            ..
        } = &mut *state
        else {
            return SocketOpResult::Err(SockError::NotSupported);
        };
        let n = bytes.len().min(4);
        let mut mask = icmp_filter.to_ne_bytes();
        mask[..n].copy_from_slice(&bytes[..n]);
        *icmp_filter = u32::from_ne_bytes(mask);
        OK
    }

    fn icmp_filter_get(&self, name: u32, buf: &mut [u8]) -> SocketOpResult {
        if name != ICMP_FILTER {
            return ENOPROTOOPT_R;
        }
        let state = self.state.lock();
        let SocketState::InetRaw {
            protocol: IPPROTO_ICMP,
            icmp_filter,
            ..
        } = &*state
        else {
            return SocketOpResult::Err(SockError::NotSupported);
        };
        put_bytes(buf, &icmp_filter.to_ne_bytes())
    }

    pub(super) fn icmp6_set(&self, name: u32, value: &[u8]) -> Option<SocketOpResult> {
        if name != ICMP6_FILTER {
            return Some(ENOPROTOOPT_R);
        }
        if value.len() < 32 {
            return Some(EINVAL_R);
        }
        let mut filter = [0u32; 8];
        for (i, chunk) in value[..32].chunks_exact(4).enumerate() {
            filter[i] = u32::from_ne_bytes(chunk.try_into().unwrap());
        }
        let mut state = self.state.lock();
        if let SocketState::Inet6Raw {
            icmp6_filter,
            icmp6_sock_id,
            ..
        } = &mut *state
        {
            *icmp6_filter = filter;
            if let Some(id) = *icmp6_sock_id {
                narf_net::ipv6::icmp6_sock::set_filter_raw(id, filter);
            }
            Some(OK)
        } else {
            Some(ENOPROTOOPT_R)
        }
    }

    pub(super) fn icmp6_get(&self, name: u32, buf: &mut [u8]) -> Option<SocketOpResult> {
        if name != ICMP6_FILTER {
            return Some(ENOPROTOOPT_R);
        }
        let state = self.state.lock();
        if let SocketState::Inet6Raw { icmp6_filter, .. } = &*state {
            let mut bytes = [0u8; 32];
            for (i, word) in icmp6_filter.iter().enumerate() {
                bytes[i * 4..(i + 1) * 4].copy_from_slice(&word.to_ne_bytes());
            }
            Some(put_bytes(buf, &bytes))
        } else {
            Some(ENOPROTOOPT_R)
        }
    }

    /// `inet_sk(sk)->inet_num`: the protocol for a raw socket, else the
    /// bound local port.
    fn inet_num(&self) -> u32 {
        if self.kind == SOCK_RAW {
            return self.protocol;
        }
        self.local_addr()
            .filter(|a| a.body.len() >= 2)
            .map_or(0, |a| u32::from(u16::from_be_bytes([a.body[0], a.body[1]])))
    }
}

/// `ip6_sock_set_addr_preferences`: `None` for a conflicting request.
fn addr_preferences(current: u32, val: u32) -> Option<u32> {
    let mut prefmask = !PREFER_SRC_MASK;
    let mut pref = 0u32;
    match val & (PREFER_SRC_PUBLIC | PREFER_SRC_TMP | PREFER_SRC_PUBTMP_DEFAULT) {
        PREFER_SRC_PUBLIC => {
            pref |= PREFER_SRC_PUBLIC;
            prefmask &= !(PREFER_SRC_PUBLIC | PREFER_SRC_TMP);
        }
        PREFER_SRC_TMP => {
            pref |= PREFER_SRC_TMP;
            prefmask &= !(PREFER_SRC_PUBLIC | PREFER_SRC_TMP);
        }
        PREFER_SRC_PUBTMP_DEFAULT => prefmask &= !(PREFER_SRC_PUBLIC | PREFER_SRC_TMP),
        0 => {}
        _ => return None,
    }
    match val & (PREFER_SRC_HOME | PREFER_SRC_COA) {
        PREFER_SRC_HOME => prefmask &= !PREFER_SRC_COA,
        PREFER_SRC_COA => pref |= PREFER_SRC_COA,
        0 => {}
        _ => return None,
    }
    match val & (PREFER_SRC_CGA | PREFER_SRC_NONCGA) {
        PREFER_SRC_CGA | PREFER_SRC_NONCGA | 0 => {}
        _ => return None,
    }
    Some((current & prefmask) | pref)
}

// ── Multicast delivery ──

/// `ip_mc_sf_allow` without source filters: a socket takes a datagram for
/// `group` arriving on `dif` when it joined that group on that device, or,
/// having not, while IP_MULTICAST_ALL is set.
pub(super) fn ip_mc_sf_allow(sock: &SocketFile, group: u32, dif: u32) -> bool {
    if !is_multicast_v4(group) {
        return true;
    }
    let o = sock.options.lock();
    o.ext
        .ip_mc_list
        .iter()
        .any(|m| m.group == group && m.ifindex == dif)
        || o.ext.ip_mc_all
}

/// `inet6_mc_check` without source filters (ifindex is not compared).
pub(super) fn inet6_mc_check(sock: &SocketFile, group: &[u8; 16]) -> bool {
    let o = sock.options.lock();
    o.ext.ipv6_mc_list.iter().any(|m| m.group == *group) || o.ext.ipv6_mc_all
}

/// Where a multicast datagram from an AF_INET socket leaves:
/// `IP_MULTICAST_IF`, else the bound device, else the route. `None` is
/// ENETUNREACH.
pub(super) fn mc_egress_v4(ns: u64, opts: &SockOptions, group: u32) -> Option<u32> {
    if opts.ext.ip_mc_index != 0 {
        return Some(opts.ext.ip_mc_index);
    }
    if opts.bindtodevice_index != 0 {
        return Some(opts.bindtodevice_index);
    }
    if opts.ext.ip_mc_addr != 0 {
        return ip_dev_find(ns, opts.ext.ip_mc_addr, true);
    }
    route_dev_v4(ns, group)
}

/// Where a multicast datagram from an AF_INET6 socket leaves: the
/// destination scope id, `IPV6_MULTICAST_IF`, the bound device, else the
/// first NIC.
pub(super) fn mc_egress_v6(ns: u64, opts: &SockOptions, scope_id: u32) -> Option<u32> {
    if scope_id != 0 {
        return Some(scope_id);
    }
    if opts.ext.ipv6_mcast_oif != 0 {
        return Some(opts.ext.ipv6_mcast_oif);
    }
    if opts.bindtodevice_index != 0 {
        return Some(opts.bindtodevice_index);
    }
    route_dev_v6(ns)
}

/// The IPv4 address a multicast from device `ifindex` carries
/// (`inet_select_addr`).
pub(super) fn mc_source_v4(ns: u64, ifindex: u32) -> u32 {
    if ifindex == LOOPBACK_IFINDEX {
        return 0x7F00_0001;
    }
    narf_net::iface::snapshot_all_in(ns)
        .into_iter()
        .find(|i| narf_net::iface::ifindex_of(&i.name) == Some(ifindex))
        .map_or(0, |i| u32::from_be_bytes(i.ipv4))
}

#[cfg(any(test, feature = "kernel-test"))]
mod tests {
    use super::*;
    use narf_kernel_test::{kernel_test_in, TestResult};
    use narf_net::iface;

    /// `ip_mc_destroy_dev` and `ipv6_mc_destroy_dev`: the next device of a number
    /// has none of the groups of the one before.
    fn smoke_groups_end_with_their_device() -> TestResult {
        const CARD: &str = "mcgone0";
        const GROUP: u32 = 0xEF01_0203;
        const GROUP6: [u8; 16] = [0xff, 5, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x12, 0x34];
        iface::register(CARD, [0x02, 0, 0, 0, 0x6d, 0x63], |_, _| Ok(()));
        let Some(ifindex) = iface::ifindex_of(CARD) else {
            return TestResult::Fail("no device");
        };
        mc_inc_v4(0, ifindex, GROUP);
        mc_inc_v6(0, ifindex, GROUP6);
        mc_inc_v4(0, LOOPBACK_IFINDEX, GROUP);
        let joined = || {
            (
                host_joined_v4(0, ifindex, GROUP),
                host_joined_v6(0, ifindex, &GROUP6),
                host_joined_v4(0, LOOPBACK_IFINDEX, GROUP),
            )
        };
        let before = joined();
        iface::unregister(CARD);
        let after = joined();
        // What a socket does when it leaves a group whose device is gone.
        mc_dec_v4(0, ifindex, GROUP);
        mc_dec_v6(0, ifindex, GROUP6);
        mc_dec_v4(0, LOOPBACK_IFINDEX, GROUP);
        if before != (true, true, true) || after != (false, false, true) {
            return TestResult::Fail("the groups are not those of the device");
        }
        TestResult::Pass
    }
    kernel_test_in!("net/socket", smoke_groups_end_with_their_device);
}
