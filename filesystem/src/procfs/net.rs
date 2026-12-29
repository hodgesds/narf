// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! `/proc/net/*` — network-subsystem visibility files.
//!
//! Each file in this module registers under `net/` and renders a
//! Linux-format text snapshot of one subsystem table. Unmodified
//! `netstat`, `ss`, `ip route`, `firewall-cmd`, container
//! runtimes, etc. all parse these formats — keeping the byte
//! layout exact is the goal.
//!
//! The net subsystem doesn't depend on `narf-filesystem` directly
//! (would create a cycle: net → fs → net). Instead, each
//! subsystem exposes a hook the FS calls into. The hooks are
//! function pointers stored as `AtomicUsize`, installed by the net
//! crate's `init_procfs_net` at boot. When a hook is absent, the
//! corresponding /proc/net/* file renders as empty (header only) —
//! matches what Linux does when the protocol module isn't loaded.
//!
//! Linux refs:
//! - `net/ipv4/proc.c`         /proc/net/{snmp,sockstat,...}
//! - `net/ipv4/tcp_ipv4.c`     `tcp4_seq_show` for /proc/net/tcp
//! - `net/ipv4/udp.c`          `udp4_seq_show` for /proc/net/udp
//! - `net/ipv4/route.c`        `rt_cpu_seq_show` for /proc/net/route
//! - `net/ipv4/arp.c`          `arp_seq_show` for /proc/net/arp
//! - `net/core/net-procfs.c`   `dev_seq_show` for /proc/net/dev
//! - `net/ipv6/proc.c`         /proc/net/{tcp6,udp6,...}
//! - `net/ipv6/addrconf.c`     `if6_seq_show` for /proc/net/if_inet6
//! - `net/ipv6/route.c`        for /proc/net/ipv6_route
//! - `net/netfilter/nf_conntrack_standalone.c`
//!   `ct_seq_show` for /proc/net/nf_conntrack

extern crate alloc;

use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::net::IpAddr;
use core::sync::atomic::{AtomicUsize, Ordering};

use super::{register_proc, slice_read, ProcFile};
use narf_lib::sync::{IrqSafeSpinLock, OnceLock};

// ── Net-subsystem snapshot hooks ────────────────────────────────
//
// Function-pointer slots, set by `net::procfs::install_hooks` at
// boot. Each hook returns either a single `String` (for files
// already rendered upstream) or a typed `Vec<…>` the local
// renderer turns into a Linux-formatted line set.

/// Which of the three kinds of entry a row of `/proc/net/tcp` is
/// (`tcp4_seq_show`). The last two are no sockets, and their rows end after the
/// reference count.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TcpRow {
    /// `get_tcp4_sock`.
    Socket,
    /// `get_openreq4`: a half-open connection of a listener.
    Request,
    /// `get_timewait4_sock`.
    TimeWait,
}

/// Snapshot of one TCB for /proc/net/tcp, with addresses of the type `A`.
/// Fields chosen to match the columns Linux emits in `tcp4_seq_show`.
#[derive(Clone, Debug)]
pub struct TcbSnapshot<A = [u8; 4]> {
    pub row: TcpRow,
    pub local_addr: A,
    pub local_port: u16,
    pub remote_addr: A,
    pub remote_port: u16,
    /// TCP state code per Linux's tcp_state numbering
    /// (`include/net/tcp_states.h`): 01=ESTABLISHED, 02=SYN_SENT,
    /// 03=SYN_RECV, 04=FIN_WAIT1, 05=FIN_WAIT2, 06=TIME_WAIT,
    /// 07=CLOSE, 08=CLOSE_WAIT, 09=LAST_ACK, 0A=LISTEN, 0B=CLOSING.
    pub state_code: u8,
    pub tx_queue: u32,
    pub rx_queue: u32,
    pub retrnsmt: u32,
    pub timer_active: u8,
    pub timer_expires: u32,
    pub probes_out: u32,
    pub rto: u32,
    pub ack_timeout: u32,
    pub ack_mode: u32,
    pub snd_cwnd: u32,
    pub snd_ssthresh: i32,
    pub uid: u32,
    pub timeout: u32,
    pub inode: u64,
}

/// The same for /proc/net/tcp6.
pub type Tcb6Snapshot = TcbSnapshot<[u8; 16]>;

#[derive(Clone, Debug)]
pub struct UdpSocketSnapshot {
    pub local_addr: [u8; 4],
    pub local_port: u16,
    pub remote_addr: [u8; 4],
    pub remote_port: u16,
    /// Connected sockets have a peer set, so report state=07 (CLOSE
    /// per Linux's UDP convention — UDP has no real state, but ss
    /// expects this column to exist) for unconnected, 01 for
    /// connected — matches what `udp4_seq_show` would print.
    pub state_code: u8,
    pub tx_queue: u32,
    pub rx_queue: u32,
    pub uid: u32,
    pub inode: u64,
    /// `sk_drops_read`: how many datagrams the socket has dropped.
    pub drops: u32,
}

#[derive(Clone, Debug)]
pub struct RawSocketSnapshot {
    pub rx_queue: u32,
    /// `sk->sk_drops`.
    pub drops: u32,
    pub local_addr: [u8; 4],
    pub remote_addr: [u8; 4],
    pub state_code: u8,
    pub uid: u32,
    pub inode: u64,
    pub protocol: u8,
}

#[derive(Clone, Debug)]
pub struct ArpSnapshot {
    pub ip: [u8; 4],
    pub mac: [u8; 6],
    pub iface: String,
    /// Linux flags from `net/ipv4/arp.c::arp_seq_show`:
    /// 0x0=Incomplete, 0x2=Complete, 0x4=Permanent, 0x6=Pub.
    pub flags: u8,
}

#[derive(Clone, Debug)]
pub struct RouteSnapshot {
    pub iface: String,
    /// Destination network address in network byte order.
    pub dst: [u8; 4],
    /// Gateway address in network byte order (0.0.0.0 = none).
    pub gateway: [u8; 4],
    /// Linux flag bits (RTF_UP=1, RTF_GATEWAY=2, RTF_HOST=4, ...).
    pub flags: u16,
    pub refcnt: u32,
    pub use_count: u32,
    pub metric: u32,
    /// Subnet mask in network byte order.
    pub mask: [u8; 4],
    pub mtu: u32,
    pub window: u32,
    pub irtt: u32,
}

#[derive(Clone, Debug)]
pub struct IfaceCounterSnapshot {
    pub name: String,
    pub rx_bytes: u64,
    pub rx_packets: u64,
    pub rx_errs: u64,
    pub rx_drop: u64,
    pub rx_fifo: u64,
    pub rx_frame: u64,
    pub rx_compressed: u64,
    pub rx_multicast: u64,
    pub tx_bytes: u64,
    pub tx_packets: u64,
    pub tx_errs: u64,
    pub tx_drop: u64,
    pub tx_fifo: u64,
    pub tx_colls: u64,
    pub tx_carrier: u64,
    pub tx_compressed: u64,
}

#[derive(Clone, Debug)]
pub struct Ipv6IfAddrSnapshot {
    pub iface: String,
    pub addr: [u8; 16],
    /// Linux `if_inet6` device index — 1-based; we use the
    /// caller-supplied value.
    pub ifindex: u32,
    pub prefix_len: u8,
    /// Address scope per RFC 4291 §2.7 — encoded as Linux's
    /// `inet6_ifaddr.scope` (0=Global, 0x10=LinkLocal, 0x20=SiteLocal).
    pub scope: u8,
    /// Address flags bitmap (Linux IFA_F_* — Tentative=0x40,
    /// Permanent=0x80, Deprecated=0x20).
    pub flags: u8,
}

#[derive(Clone, Debug)]
pub struct Ipv6RouteSnapshot {
    pub dst: [u8; 16],
    pub dst_prefix_len: u8,
    pub src: [u8; 16],
    pub src_prefix_len: u8,
    pub gateway: [u8; 16],
    pub metric: u32,
    pub refcnt: u32,
    pub use_count: u32,
    pub flags: u32,
    pub iface: String,
}

#[derive(Clone, Debug)]
pub struct ConntrackSnapshot {
    /// "ipv4" or "ipv6".
    pub l3proto: &'static str,
    /// 2 for IPv4, 10 for IPv6 (Linux AF_INET / AF_INET6).
    pub l3proto_num: u8,
    /// "tcp", "udp", "icmp", "icmpv6", ... or "unknown".
    pub l4proto: &'static str,
    /// IPPROTO number (6=tcp, 17=udp, 1=icmp).
    pub l4proto_num: u8,
    pub timeout: u32,
    /// The state of a TCP connection; empty for any other flow.
    pub state: &'static str,
    /// The ports of TCP and UDP; for ICMP `sport` has the type and the code of
    /// the message and `dport` its identifier, and so for ICMPv6.
    pub orig_src: IpAddr,
    pub orig_dst: IpAddr,
    pub orig_sport: u16,
    pub orig_dport: u16,
    pub reply_src: IpAddr,
    pub reply_dst: IpAddr,
    pub reply_sport: u16,
    pub reply_dport: u16,
    /// The responder has answered.
    pub seen_reply: bool,
    pub assured: bool,
    pub use_count: u32,
}

/// SNMP MIB counters per RFC 1213 — populated by the net stack.
#[derive(Clone, Debug, Default)]
pub struct SnmpMib {
    // IP
    pub ip_forwarding: u64,
    pub ip_default_ttl: u64,
    pub ip_in_receives: u64,
    pub ip_in_hdr_errors: u64,
    pub ip_in_addr_errors: u64,
    pub ip_forwd_datagrams: u64,
    pub ip_in_unknown_protos: u64,
    pub ip_in_discards: u64,
    pub ip_in_delivers: u64,
    pub ip_out_requests: u64,
    pub ip_out_discards: u64,
    pub ip_out_no_routes: u64,
    pub ip_reasm_timeout: u64,
    pub ip_reasm_reqds: u64,
    pub ip_reasm_oks: u64,
    pub ip_reasm_fails: u64,
    pub ip_frag_oks: u64,
    pub ip_frag_fails: u64,
    pub ip_frag_creates: u64,
    pub ip_out_transmits: u64,
    /// The values of [`IP_EXT_NAMES`].
    pub ip_ext: [u64; 18],

    // ICMP
    pub icmp_in_msgs: u64,
    pub icmp_in_errors: u64,
    pub icmp_in_csum_errors: u64,
    pub icmp_out_msgs: u64,
    pub icmp_out_errors: u64,
    /// Messages that the host had sent enough of, and their destination.
    pub icmp_out_rate_limit_global: u64,
    pub icmp_out_rate_limit_host: u64,
    /// How many messages of a type came in, and from 256 on were sent, for those types that
    /// there were any of (`icmpmsg_mib`).
    pub icmp_types: Vec<(u16, u64)>,

    // TCP (15 standard MIB counters)
    pub tcp_rto_algorithm: u64,
    pub tcp_rto_min: u64,
    pub tcp_rto_max: u64,
    pub tcp_max_conn: u64,
    pub tcp_active_opens: u64,
    pub tcp_passive_opens: u64,
    pub tcp_attempt_fails: u64,
    pub tcp_estab_resets: u64,
    pub tcp_curr_estab: u64,
    pub tcp_in_segs: u64,
    pub tcp_out_segs: u64,
    pub tcp_retrans_segs: u64,
    pub tcp_in_errs: u64,
    pub tcp_out_rsts: u64,
    pub tcp_in_csum_errors: u64,
    /// The `TcpExt` counters the stack keeps (`net::tcp::mib`, and
    /// `net::sk_mem` those about memory), by their name in
    /// `/proc/net/netstat`.
    pub tcp_ext: Vec<(&'static str, u64)>,

    // UDP
    pub udp_in_datagrams: u64,
    pub udp_no_ports: u64,
    pub udp_in_errors: u64,
    pub udp_out_datagrams: u64,
    pub udp_rcvbuf_errors: u64,
    pub udp_sndbuf_errors: u64,
    pub udp_in_csum_errors: u64,
    pub udp_ignored_multi: u64,
    pub udp_mem_errors: u64,
}

// ── Hook slots ──────────────────────────────────────────────────

type TcpSnapshotFn = fn(u64) -> Vec<TcbSnapshot>;
type UdpSnapshotFn = fn(u64) -> Vec<UdpSocketSnapshot>;
type RawSnapshotFn = fn(u64) -> Vec<RawSocketSnapshot>;
type ArpSnapshotFn = fn(u64) -> Vec<ArpSnapshot>;
type RouteSnapshotFn = fn(u64) -> Vec<RouteSnapshot>;
type IfaceCountersFn = fn(u64) -> Vec<IfaceCounterSnapshot>;
type Ipv6IfAddrFn = fn(u64) -> Vec<Ipv6IfAddrSnapshot>;
type Ipv6RouteFn = fn(u64) -> Vec<Ipv6RouteSnapshot>;
type ConntrackFn = fn(u64) -> Vec<ConntrackSnapshot>;
type SnmpFn = fn(u64) -> SnmpMib;
type Tcp6SnapshotFn = fn(u64) -> Vec<Tcb6Snapshot>;
type Udp6SnapshotFn = fn(u64) -> Vec<Udp6SocketSnapshot>;
type Raw6SnapshotFn = fn(u64) -> Vec<Raw6SocketSnapshot>;

#[derive(Clone, Debug)]
pub struct Udp6SocketSnapshot {
    pub local_addr: [u8; 16],
    pub local_port: u16,
    pub remote_addr: [u8; 16],
    pub remote_port: u16,
    pub state_code: u8,
    pub tx_queue: u32,
    pub rx_queue: u32,
    pub uid: u32,
    pub inode: u64,
    /// `sk_drops_read`: how many datagrams the socket has dropped.
    pub drops: u32,
}

#[derive(Clone, Debug)]
pub struct Raw6SocketSnapshot {
    pub rx_queue: u32,
    /// `sk->sk_drops`.
    pub drops: u32,
    pub local_addr: [u8; 16],
    pub remote_addr: [u8; 16],
    pub state_code: u8,
    pub uid: u32,
    pub inode: u64,
    pub protocol: u8,
}

static TCP_HOOK: AtomicUsize = AtomicUsize::new(0);
static UDP_HOOK: AtomicUsize = AtomicUsize::new(0);
static RAW_HOOK: AtomicUsize = AtomicUsize::new(0);
static ARP_HOOK: AtomicUsize = AtomicUsize::new(0);
static ROUTE_HOOK: AtomicUsize = AtomicUsize::new(0);
static IFACE_COUNTERS_HOOK: AtomicUsize = AtomicUsize::new(0);
static IPV6_IFADDR_HOOK: AtomicUsize = AtomicUsize::new(0);
static IPV6_ROUTE_HOOK: AtomicUsize = AtomicUsize::new(0);
static CONNTRACK_HOOK: AtomicUsize = AtomicUsize::new(0);
static CONNTRACK_COUNT: OnceLock<fn(u64) -> usize> = OnceLock::new();
static SOCK_MEM: OnceLock<fn(u64) -> SockMem> = OnceLock::new();
static SNMP_HOOK: AtomicUsize = AtomicUsize::new(0);
static TCP6_HOOK: AtomicUsize = AtomicUsize::new(0);
static UDP6_HOOK: AtomicUsize = AtomicUsize::new(0);
static RAW6_HOOK: AtomicUsize = AtomicUsize::new(0);

/// Install what `/proc/sys/net/netfilter/nf_conntrack_count` shows for a
/// network namespace.
pub fn install_conntrack_count(count: fn(u64) -> usize) {
    let _ = CONNTRACK_COUNT.set(count);
}

/// What `/proc/net/sockstat` and `sockstat6` show of the memory of sockets and
/// fragments.
#[derive(Clone, Copy, Debug, Default)]
pub struct SockMem {
    /// Pages held by the TCP and the UDP sockets of all namespaces.
    pub tcp: u64,
    pub udp: u64,
    /// TCP sockets of all namespaces, and those that no process has any more.
    pub tcp_sockets: u64,
    pub tcp_orphans: u64,
    /// Datagrams of the namespace that wait for more fragments, and their
    /// bytes.
    pub frag4: (usize, usize),
    pub frag6: (usize, usize),
}

/// Install the source of [`SockMem`].
pub fn install_sock_mem(sock_mem: fn(u64) -> SockMem) {
    let _ = SOCK_MEM.set(sock_mem);
}

fn sock_mem(namespace: u64) -> SockMem {
    SOCK_MEM
        .get()
        .map_or_else(SockMem::default, |sock_mem| sock_mem(namespace))
}

/// Install the per-subsystem snapshot hooks. Called by the net
/// crate's init path before `register_all()` exposes the files.
#[allow(clippy::too_many_arguments)] // one arg per protocol hook; bundling would obscure the layout
pub fn install_hooks(
    tcp: TcpSnapshotFn,
    udp: UdpSnapshotFn,
    raw: RawSnapshotFn,
    arp: ArpSnapshotFn,
    route: RouteSnapshotFn,
    iface_counters: IfaceCountersFn,
    ipv6_ifaddr: Ipv6IfAddrFn,
    ipv6_route: Ipv6RouteFn,
    conntrack: ConntrackFn,
    snmp: SnmpFn,
    tcp6: Tcp6SnapshotFn,
    udp6: Udp6SnapshotFn,
    raw6: Raw6SnapshotFn,
) {
    TCP_HOOK.store(tcp as usize, Ordering::Release);
    UDP_HOOK.store(udp as usize, Ordering::Release);
    RAW_HOOK.store(raw as usize, Ordering::Release);
    ARP_HOOK.store(arp as usize, Ordering::Release);
    ROUTE_HOOK.store(route as usize, Ordering::Release);
    IFACE_COUNTERS_HOOK.store(iface_counters as usize, Ordering::Release);
    IPV6_IFADDR_HOOK.store(ipv6_ifaddr as usize, Ordering::Release);
    IPV6_ROUTE_HOOK.store(ipv6_route as usize, Ordering::Release);
    CONNTRACK_HOOK.store(conntrack as usize, Ordering::Release);
    SNMP_HOOK.store(snmp as usize, Ordering::Release);
    TCP6_HOOK.store(tcp6 as usize, Ordering::Release);
    UDP6_HOOK.store(udp6 as usize, Ordering::Release);
    RAW6_HOOK.store(raw6 as usize, Ordering::Release);
}

fn tcp_snapshot(namespace: u64) -> Vec<TcbSnapshot> {
    let v = TCP_HOOK.load(Ordering::Acquire);
    if v == 0 {
        return Vec::new();
    }
    // SAFETY: v was stored by install_hooks as a TcpSnapshotFn fn-pointer; non-zero confirms it.
    let f: TcpSnapshotFn = unsafe { core::mem::transmute(v) };
    f(namespace)
}

fn udp_snapshot(namespace: u64) -> Vec<UdpSocketSnapshot> {
    let v = UDP_HOOK.load(Ordering::Acquire);
    if v == 0 {
        return Vec::new();
    }
    // SAFETY: v was stored by install_hooks as a UdpSnapshotFn fn-pointer; non-zero confirms it.
    let f: UdpSnapshotFn = unsafe { core::mem::transmute(v) };
    f(namespace)
}

fn raw_snapshot(namespace: u64) -> Vec<RawSocketSnapshot> {
    let v = RAW_HOOK.load(Ordering::Acquire);
    if v == 0 {
        return Vec::new();
    }
    // SAFETY: v was stored by install_hooks as a RawSnapshotFn fn-pointer; non-zero confirms it.
    let f: RawSnapshotFn = unsafe { core::mem::transmute(v) };
    f(namespace)
}

fn arp_snapshot(namespace: u64) -> Vec<ArpSnapshot> {
    let v = ARP_HOOK.load(Ordering::Acquire);
    if v == 0 {
        return Vec::new();
    }
    // SAFETY: v was stored by install_hooks as an ArpSnapshotFn fn-pointer; non-zero confirms it.
    let f: ArpSnapshotFn = unsafe { core::mem::transmute(v) };
    f(namespace)
}

fn route_snapshot(namespace: u64) -> Vec<RouteSnapshot> {
    let v = ROUTE_HOOK.load(Ordering::Acquire);
    if v == 0 {
        return Vec::new();
    }
    // SAFETY: v was stored by install_hooks as a RouteSnapshotFn fn-pointer; non-zero confirms it.
    let f: RouteSnapshotFn = unsafe { core::mem::transmute(v) };
    f(namespace)
}

fn iface_counters(namespace: u64) -> Vec<IfaceCounterSnapshot> {
    let v = IFACE_COUNTERS_HOOK.load(Ordering::Acquire);
    if v == 0 {
        return Vec::new();
    }
    // SAFETY: v was stored by install_hooks as an IfaceCountersFn fn-pointer; non-zero confirms it.
    let f: IfaceCountersFn = unsafe { core::mem::transmute(v) };
    f(namespace)
}

fn ipv6_ifaddr_snapshot(namespace: u64) -> Vec<Ipv6IfAddrSnapshot> {
    let v = IPV6_IFADDR_HOOK.load(Ordering::Acquire);
    if v == 0 {
        return Vec::new();
    }
    // SAFETY: v was stored by install_hooks as an Ipv6IfAddrFn fn-pointer; non-zero confirms it.
    let f: Ipv6IfAddrFn = unsafe { core::mem::transmute(v) };
    f(namespace)
}

fn ipv6_route_snapshot(namespace: u64) -> Vec<Ipv6RouteSnapshot> {
    let v = IPV6_ROUTE_HOOK.load(Ordering::Acquire);
    if v == 0 {
        return Vec::new();
    }
    // SAFETY: v was stored by install_hooks as an Ipv6RouteFn fn-pointer; non-zero confirms it.
    let f: Ipv6RouteFn = unsafe { core::mem::transmute(v) };
    f(namespace)
}

fn conntrack_snapshot(namespace: u64) -> Vec<ConntrackSnapshot> {
    let v = CONNTRACK_HOOK.load(Ordering::Acquire);
    if v == 0 {
        return Vec::new();
    }
    // SAFETY: v was stored by install_hooks as a ConntrackFn fn-pointer; non-zero confirms it.
    let f: ConntrackFn = unsafe { core::mem::transmute(v) };
    f(namespace)
}

fn snmp_snapshot(namespace: u64) -> SnmpMib {
    let v = SNMP_HOOK.load(Ordering::Acquire);
    if v == 0 {
        return SnmpMib::default();
    }
    // SAFETY: v was stored by install_hooks as a SnmpFn fn-pointer; non-zero confirms it.
    let f: SnmpFn = unsafe { core::mem::transmute(v) };
    f(namespace)
}

fn tcp6_snapshot(namespace: u64) -> Vec<Tcb6Snapshot> {
    let v = TCP6_HOOK.load(Ordering::Acquire);
    if v == 0 {
        return Vec::new();
    }
    // SAFETY: v was stored by install_hooks as a Tcp6SnapshotFn fn-pointer; non-zero confirms it.
    let f: Tcp6SnapshotFn = unsafe { core::mem::transmute(v) };
    f(namespace)
}

fn udp6_snapshot(namespace: u64) -> Vec<Udp6SocketSnapshot> {
    let v = UDP6_HOOK.load(Ordering::Acquire);
    if v == 0 {
        return Vec::new();
    }
    // SAFETY: v was stored by install_hooks as a Udp6SnapshotFn fn-pointer; non-zero confirms it.
    let f: Udp6SnapshotFn = unsafe { core::mem::transmute(v) };
    f(namespace)
}

fn raw6_snapshot(namespace: u64) -> Vec<Raw6SocketSnapshot> {
    let v = RAW6_HOOK.load(Ordering::Acquire);
    if v == 0 {
        return Vec::new();
    }
    // SAFETY: v was stored by install_hooks as a Raw6SnapshotFn fn-pointer; non-zero confirms it.
    let f: Raw6SnapshotFn = unsafe { core::mem::transmute(v) };
    f(namespace)
}

// ── Formatting helpers ──────────────────────────────────────────

/// Format an IPv4 address + port as Linux's `AABBCCDD:PPPP` style.
/// The address bytes go big-endian-first into the hex string, but
/// each *u32 word* is little-endian: Linux prints
/// `127.0.0.1` as `0100007F` because each 4-byte network-order word
/// is reversed to host order on x86. We mirror that here so
/// netstat's parser sees the same string.
///
/// Linux ref: `net/ipv4/tcp_ipv4.c:get_tcp4_sock`.
pub(crate) fn fmt_ipv4_port(addr: [u8; 4], port: u16) -> String {
    use core::fmt::Write as _;
    let mut s = String::with_capacity(13);
    // Little-endian per-word: print bytes in reverse host order.
    let _ = write!(
        s,
        "{:02X}{:02X}{:02X}{:02X}:{:04X}",
        addr[3], addr[2], addr[1], addr[0], port
    );
    s
}

/// Format an IPv6 address + port as Linux's 32-hex-digit style. The
/// IPv6 address is split into four 32-bit words and each word is
/// printed in host-endian (little-endian on x86) — same pattern as
/// IPv4 above. Linux ref: `net/ipv6/tcp_ipv6.c:get_tcp6_sock`.
pub(crate) fn fmt_ipv6_port(addr: [u8; 16], port: u16) -> String {
    use core::fmt::Write as _;
    let mut s = String::with_capacity(38);
    for word in 0..4 {
        let base = word * 4;
        // Little-endian word print.
        let _ = write!(
            s,
            "{:02X}{:02X}{:02X}{:02X}",
            addr[base + 3],
            addr[base + 2],
            addr[base + 1],
            addr[base]
        );
    }
    let _ = write!(s, ":{:04X}", port);
    s
}

/// Format an IPv6 address as 32 hex digits with no port/colon.
/// Used by /proc/net/if_inet6 + ipv6_route which encode addresses
/// purely as packed hex bytes (no per-word endian swap; the file
/// is documented in addrconf.c as "raw bytes hexlified").
pub(crate) fn fmt_ipv6_raw(addr: [u8; 16]) -> String {
    use core::fmt::Write as _;
    let mut s = String::with_capacity(32);
    for b in addr.iter() {
        let _ = write!(s, "{:02x}", b);
    }
    s
}

/// IPv4 socket-table header. IPv6 spells out `remote_address`; lsof checks
/// that label before parsing any rows (Linux dialect, get_tcpudp6/get_raw6).
/// Trailing newline included so the per-line emitter just writes
/// the next line directly.
const SOCK_HDR_LINE: &str =
    "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n";

/// `raw_seq_show`.
const RAW_HDR_LINE: &str =
    "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode ref pointer drops\n";

/// `udp4_seq_show`, and `IPV6_SEQ_DGRAM_HEADER`.
const UDP_HDR_LINE: &str =
    "   sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode ref pointer drops\n";
const UDP6_HDR_LINE: &str =
    "  sl  local_address                         remote_address                        st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode ref pointer drops\n";

const SOCK6_HDR_LINE: &str =
    "  sl  local_address remote_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n";

/// Exercise the production table readers with cross-crate adapters before
/// boot-smoke installs them. Restore the previous hooks for the next test.
#[cfg(feature = "kernel-test")]
pub fn __test_with_tcp_hooks<T>(
    tcp: fn(u64) -> Vec<TcbSnapshot>,
    tcp6: fn(u64) -> Vec<Tcb6Snapshot>,
    test: impl FnOnce() -> T,
) -> T {
    struct Restore(usize, usize);
    impl Drop for Restore {
        fn drop(&mut self) {
            TCP_HOOK.store(self.0, Ordering::Release);
            TCP6_HOOK.store(self.1, Ordering::Release);
        }
    }
    let _restore = Restore(
        TCP_HOOK.swap(tcp as usize, Ordering::AcqRel),
        TCP6_HOOK.swap(tcp6 as usize, Ordering::AcqRel),
    );
    test()
}

// ── ProcFile impls ──────────────────────────────────────────────

fn render_tcp(namespace: u64) -> Vec<u8> {
    render_tcp_rows(SOCK_HDR_LINE, tcp_snapshot(namespace), fmt_ipv4_port)
}

/// The rows behind `header`, with `name` for an address and a port.
fn render_tcp_rows<A>(
    header: &str,
    rows: Vec<TcbSnapshot<A>>,
    name: fn(A, u16) -> String,
) -> Vec<u8> {
    use core::fmt::Write as _;
    let mut s = String::from(header);
    for (i, tcb) in rows.into_iter().enumerate() {
        let local = name(tcb.local_addr, tcb.local_port);
        let remote = name(tcb.remote_addr, tcb.remote_port);
        let refcnt = match tcb.row {
            TcpRow::Socket => 2,
            TcpRow::Request => 0,
            TcpRow::TimeWait => 3,
        };
        let _ = write!(
            s,
            "{:>4}: {} {} {:02X} {:08X}:{:08X} {:02X}:{:08X} {:08X} {:>5} {:>8} {} {} 0000000000000000",
            i,
            local,
            remote,
            tcb.state_code,
            tcb.tx_queue,
            tcb.rx_queue,
            tcb.timer_active,
            tcb.timer_expires,
            tcb.retrnsmt,
            tcb.uid,
            tcb.probes_out,
            tcb.inode,
            refcnt,
        );
        if tcb.row == TcpRow::Socket {
            let _ = write!(
                s,
                " {:>8} {:>8} {} {:>5} {:>5}",
                tcb.rto, tcb.ack_timeout, tcb.ack_mode, tcb.snd_cwnd, tcb.snd_ssthresh,
            );
        }
        s.push('\n');
    }
    s.into_bytes()
}

fn render_udp(namespace: u64) -> Vec<u8> {
    use core::fmt::Write as _;
    let mut s = String::from(UDP_HDR_LINE);
    for (i, u) in udp_snapshot(namespace).into_iter().enumerate() {
        let local = fmt_ipv4_port(u.local_addr, u.local_port);
        let remote = fmt_ipv4_port(u.remote_addr, u.remote_port);
        let _ = writeln!(
            s,
            "{:>4}: {} {} {:02X} {:08X}:{:08X} {:02X}:{:08X} {:08X} {:>5}        0 {} 2 0 {}",
            i,
            local,
            remote,
            u.state_code,
            u.tx_queue,
            u.rx_queue,
            0u8,
            0u32,
            0u32,
            u.uid,
            u.inode,
            u.drops,
        );
    }
    s.into_bytes()
}

fn render_raw(namespace: u64) -> Vec<u8> {
    use core::fmt::Write as _;
    let mut s = String::from(RAW_HDR_LINE);
    for (i, r) in raw_snapshot(namespace).into_iter().enumerate() {
        let local = fmt_ipv4_port(r.local_addr, u16::from(r.protocol));
        let remote = fmt_ipv4_port(r.remote_addr, 0);
        let _ = writeln!(
            s,
            "{:>4}: {} {} {:02X} 00000000:{:08X} 00:00000000 00000000 {:>5}        0 {} 2 0 {}",
            i, local, remote, r.state_code, r.rx_queue, r.uid, r.inode, r.drops,
        );
    }
    s.into_bytes()
}

fn render_tcp6(namespace: u64) -> Vec<u8> {
    render_tcp_rows(SOCK6_HDR_LINE, tcp6_snapshot(namespace), fmt_ipv6_port)
}

fn render_udp6(namespace: u64) -> Vec<u8> {
    use core::fmt::Write as _;
    let mut s = String::from(UDP6_HDR_LINE);
    for (i, u) in udp6_snapshot(namespace).into_iter().enumerate() {
        let local = fmt_ipv6_port(u.local_addr, u.local_port);
        let remote = fmt_ipv6_port(u.remote_addr, u.remote_port);
        let _ = writeln!(
            s,
            "{:>4}: {} {} {:02X} {:08X}:{:08X} {:02X}:{:08X} {:08X} {:>5}        0 {} 2 0 {}",
            i,
            local,
            remote,
            u.state_code,
            u.tx_queue,
            u.rx_queue,
            0u8,
            0u32,
            0u32,
            u.uid,
            u.inode,
            u.drops,
        );
    }
    s.into_bytes()
}

fn render_raw6(namespace: u64) -> Vec<u8> {
    use core::fmt::Write as _;
    let mut s = String::from(UDP6_HDR_LINE);
    for (i, r) in raw6_snapshot(namespace).into_iter().enumerate() {
        let local = fmt_ipv6_port(r.local_addr, u16::from(r.protocol));
        let remote = fmt_ipv6_port(r.remote_addr, 0);
        let _ = writeln!(
            s,
            "{:>4}: {} {} {:02X} 00000000:{:08X} 00:00000000 00000000 {:>5}        0 {} 2 0 {}",
            i, local, remote, r.state_code, r.rx_queue, r.uid, r.inode, r.drops,
        );
    }
    s.into_bytes()
}

fn tcp_rows<A>(rows: &[TcbSnapshot<A>], kind: TcpRow) -> usize {
    rows.iter().filter(|t| t.row == kind).count()
}

fn render_sockstat(namespace: u64) -> Vec<u8> {
    use core::fmt::Write as _;
    let tcp = tcp_snapshot(namespace);
    let udp = udp_snapshot(namespace);
    let raw = raw_snapshot(namespace);
    let mem = sock_mem(namespace);
    let tcp_inuse = tcp_rows(&tcp, TcpRow::Socket);
    // `tcp_death_row.tw_refcount` is of both families.
    let tcp_tw =
        tcp_rows(&tcp, TcpRow::TimeWait) + tcp_rows(&tcp6_snapshot(namespace), TcpRow::TimeWait);
    let used = tcp_inuse
        .saturating_add(udp.len())
        .saturating_add(raw.len());
    let mut s = String::new();
    let _ = writeln!(s, "sockets: used {used}");
    let _ = writeln!(
        s,
        "TCP: inuse {tcp_inuse} orphan {} tw {tcp_tw} alloc {} mem {}",
        mem.tcp_orphans, mem.tcp_sockets, mem.tcp
    );
    let _ = writeln!(s, "UDP: inuse {} mem {}", udp.len(), mem.udp);
    let _ = writeln!(s, "UDPLITE: inuse 0");
    let _ = writeln!(s, "RAW: inuse {}", raw.len());
    let _ = writeln!(s, "FRAG: inuse {} memory {}", mem.frag4.0, mem.frag4.1);
    s.into_bytes()
}

fn render_sockstat6(namespace: u64) -> Vec<u8> {
    use core::fmt::Write as _;
    let mut s = String::new();
    let tcp6_inuse = tcp_rows(&tcp6_snapshot(namespace), TcpRow::Socket);
    let _ = writeln!(s, "TCP6: inuse {tcp6_inuse}");
    let _ = writeln!(s, "UDP6: inuse {}", udp6_snapshot(namespace).len());
    let _ = writeln!(s, "UDPLITE6: inuse 0");
    let _ = writeln!(s, "RAW6: inuse {}", raw6_snapshot(namespace).len());
    let frag6 = sock_mem(namespace).frag6;
    let _ = writeln!(s, "FRAG6: inuse {} memory {}", frag6.0, frag6.1);
    s.into_bytes()
}

/// `snmp4_net_list` (`net/ipv4/proc.c`): the `TcpExt` columns in order.
const TCP_EXT_NAMES: &[&str] = &[
    "SyncookiesSent",
    "SyncookiesRecv",
    "SyncookiesFailed",
    "EmbryonicRsts",
    "PruneCalled",
    "RcvPruned",
    "OfoPruned",
    "OutOfWindowIcmps",
    "LockDroppedIcmps",
    "ArpFilter",
    "TW",
    "TWRecycled",
    "TWKilled",
    "PAWSActive",
    "PAWSEstab",
    "BeyondWindow",
    "TSEcrRejected",
    "PAWSOldAck",
    "PAWSTimewait",
    "DelayedACKs",
    "DelayedACKLocked",
    "DelayedACKLost",
    "ListenOverflows",
    "ListenDrops",
    "TCPHPHits",
    "TCPPureAcks",
    "TCPHPAcks",
    "TCPRenoRecovery",
    "TCPSackRecovery",
    "TCPSACKReneging",
    "TCPSACKReorder",
    "TCPRenoReorder",
    "TCPTSReorder",
    "TCPFullUndo",
    "TCPPartialUndo",
    "TCPDSACKUndo",
    "TCPLossUndo",
    "TCPLostRetransmit",
    "TCPRenoFailures",
    "TCPSackFailures",
    "TCPLossFailures",
    "TCPFastRetrans",
    "TCPSlowStartRetrans",
    "TCPTimeouts",
    "TCPLossProbes",
    "TCPLossProbeRecovery",
    "TCPRenoRecoveryFail",
    "TCPSackRecoveryFail",
    "TCPRcvCollapsed",
    "TCPBacklogCoalesce",
    "TCPDSACKOldSent",
    "TCPDSACKOfoSent",
    "TCPDSACKRecv",
    "TCPDSACKOfoRecv",
    "TCPAbortOnData",
    "TCPAbortOnClose",
    "TCPAbortOnMemory",
    "TCPAbortOnTimeout",
    "TCPAbortOnLinger",
    "TCPAbortFailed",
    "TCPMemoryPressures",
    "TCPMemoryPressuresChrono",
    "TCPSACKDiscard",
    "TCPDSACKIgnoredOld",
    "TCPDSACKIgnoredNoUndo",
    "TCPSpuriousRTOs",
    "TCPMD5NotFound",
    "TCPMD5Unexpected",
    "TCPMD5Failure",
    "TCPSackShifted",
    "TCPSackMerged",
    "TCPSackShiftFallback",
    "TCPBacklogDrop",
    "PFMemallocDrop",
    "TCPMinTTLDrop",
    "TCPDeferAcceptDrop",
    "IPReversePathFilter",
    "TCPTimeWaitOverflow",
    "TCPReqQFullDoCookies",
    "TCPReqQFullDrop",
    "TCPRetransFail",
    "TCPRcvCoalesce",
    "TCPOFOQueue",
    "TCPOFODrop",
    "TCPOFOMerge",
    "TCPChallengeACK",
    "TCPSYNChallenge",
    "TCPFastOpenActive",
    "TCPFastOpenActiveFail",
    "TCPFastOpenPassive",
    "TCPFastOpenPassiveFail",
    "TCPFastOpenListenOverflow",
    "TCPFastOpenCookieReqd",
    "TCPFastOpenBlackhole",
    "TCPSpuriousRtxHostQueues",
    "BusyPollRxPackets",
    "TCPAutoCorking",
    "TCPFromZeroWindowAdv",
    "TCPToZeroWindowAdv",
    "TCPWantZeroWindowAdv",
    "TCPSynRetrans",
    "TCPOrigDataSent",
    "TCPHystartTrainDetect",
    "TCPHystartTrainCwnd",
    "TCPHystartDelayDetect",
    "TCPHystartDelayCwnd",
    "TCPACKSkippedSynRecv",
    "TCPACKSkippedPAWS",
    "TCPACKSkippedSeq",
    "TCPACKSkippedFinWait2",
    "TCPACKSkippedTimeWait",
    "TCPACKSkippedChallenge",
    "TCPWinProbe",
    "TCPKeepAlive",
    "TCPMTUPFail",
    "TCPMTUPSuccess",
    "TCPDelivered",
    "TCPDeliveredCE",
    "TCPAckCompressed",
    "TCPZeroWindowDrop",
    "TCPRcvQDrop",
    "TCPWqueueTooBig",
    "TCPFastOpenPassiveAltKey",
    "TcpTimeoutRehash",
    "TcpDuplicateDataRehash",
    "TCPDSACKRecvSegs",
    "TCPDSACKIgnoredDubious",
    "TCPMigrateReqSuccess",
    "TCPMigrateReqFailure",
    "TCPPLBRehash",
    "TCPAORequired",
    "TCPAOBad",
    "TCPAOKeyNotFound",
    "TCPAOGood",
    "TCPAODroppedIcmps",
];

/// The two `TcpExt` rows: every column of Linux, 0 for what NARF does not
/// count.
fn render_tcp_ext(counters: &[(&'static str, u64)]) -> String {
    use core::fmt::Write as _;
    let mut names = String::from("TcpExt:");
    let mut values = String::from("TcpExt:");
    for name in TCP_EXT_NAMES {
        let value = counters
            .iter()
            .find(|(counter, _)| counter == name)
            .map_or(0, |(_, value)| *value);
        let _ = write!(names, " {name}");
        let _ = write!(values, " {value}");
    }
    alloc::format!("{names}\n{values}\n")
}

/// `snmp4_ipextstats_list`.
const IP_EXT_NAMES: [&str; 18] = [
    "InNoRoutes",
    "InTruncatedPkts",
    "InMcastPkts",
    "OutMcastPkts",
    "InBcastPkts",
    "OutBcastPkts",
    "InOctets",
    "OutOctets",
    "InMcastOctets",
    "OutMcastOctets",
    "InBcastOctets",
    "OutBcastOctets",
    "InCsumErrors",
    "InNoECTPkts",
    "InECT1Pkts",
    "InECT0Pkts",
    "InCEPkts",
    "ReasmOverlaps",
];

/// The two `IpExt` rows.
fn render_ip_ext(values: &[u64; 18]) -> String {
    use core::fmt::Write as _;
    let mut names = String::from("IpExt:");
    let mut shown = String::from("IpExt:");
    for (name, value) in IP_EXT_NAMES.iter().zip(values) {
        let _ = write!(names, " {name}");
        let _ = write!(shown, " {value}");
    }
    alloc::format!("{names}\n{shown}\n")
}

fn render_netstat(namespace: u64) -> Vec<u8> {
    let m = snmp_snapshot(namespace);
    // Linux emits each MIB family as a header row followed by a value row.
    // Keep the two lists positionally identical: iproute2 and procps parse
    // them by zipping fields rather than by accepting ad-hoc key/value text.
    alloc::format!(
        "{}{}\
MPTcpExt: MPCapableSYNRX MPCapableSYNTX MPCapableSYNACKRX MPCapableACKRX\n\
MPTcpExt: 0 0 0 0\n",
        render_tcp_ext(&m.tcp_ext),
        render_ip_ext(&m.ip_ext),
    )
    .into_bytes()
}

/// What IPv6 has counted in a network namespace, or on the device of it that the kernel
/// calls so.
pub type Snmp6Fn = fn(u64, Option<&str>) -> String;

static SNMP6: OnceLock<Snmp6Fn> = OnceLock::new();

/// Install what `/proc/net/snmp6` and `/proc/net/dev_snmp6/<dev>` show.
pub fn install_snmp6(render: Snmp6Fn) {
    let _ = SNMP6.set(render);
}

fn snmp6(namespace: u64, device: Option<&str>) -> Vec<u8> {
    let render = SNMP6.get();
    render.map_or_else(Vec::new, |render| render(namespace, device).into_bytes())
}

fn render_snmp6(namespace: u64) -> Vec<u8> {
    snmp6(namespace, None)
}

/// What the devices of a network namespace listen to in IPv4 beside addresses of their own,
/// each as its file shows it.
#[derive(Clone, Copy, Debug)]
pub struct Ipv4Groups {
    /// The multicast groups (`igmp_mc_seq_show`).
    pub igmp: fn(u64) -> String,
    /// The sources that are wanted there, and those that are not (`igmp_mcf_seq_show`).
    pub mcfilter: fn(u64) -> String,
}

static IPV4_GROUPS: OnceLock<Ipv4Groups> = OnceLock::new();

/// Install what `/proc/net/igmp` and `mcfilter` show.
pub fn install_ipv4_groups(files: Ipv4Groups) {
    let _ = IPV4_GROUPS.set(files);
}

fn ipv4_groups(namespace: u64, file: fn(&Ipv4Groups) -> fn(u64) -> String) -> Vec<u8> {
    let files = IPV4_GROUPS.get();
    files.map_or_else(Vec::new, |files| file(files)(namespace).into_bytes())
}

fn render_igmp(namespace: u64) -> Vec<u8> {
    ipv4_groups(namespace, |files| files.igmp)
}

fn render_mcfilter(namespace: u64) -> Vec<u8> {
    ipv4_groups(namespace, |files| files.mcfilter)
}

/// What the devices of a network namespace listen to in IPv6 beside addresses of their
/// own, each as its file shows it.
#[derive(Clone, Copy, Debug)]
pub struct Ipv6Groups {
    /// The multicast groups (`igmp6_mc_seq_show`).
    pub igmp6: fn(u64) -> String,
    /// The sources that are wanted there, and those that are not (`igmp6_mcf_seq_show`).
    pub mcfilter6: fn(u64) -> String,
    /// The anycast addresses (`ac6_seq_show`).
    pub anycast6: fn(u64) -> String,
}

static IPV6_GROUPS: OnceLock<Ipv6Groups> = OnceLock::new();

/// Install what `/proc/net/igmp6`, `mcfilter6` and `anycast6` show.
pub fn install_ipv6_groups(files: Ipv6Groups) {
    let _ = IPV6_GROUPS.set(files);
}

fn ipv6_groups(namespace: u64, file: fn(&Ipv6Groups) -> fn(u64) -> String) -> Vec<u8> {
    let files = IPV6_GROUPS.get();
    files.map_or_else(Vec::new, |files| file(files)(namespace).into_bytes())
}

fn render_igmp6(namespace: u64) -> Vec<u8> {
    ipv6_groups(namespace, |files| files.igmp6)
}

fn render_mcfilter6(namespace: u64) -> Vec<u8> {
    ipv6_groups(namespace, |files| files.mcfilter6)
}

fn render_anycast6(namespace: u64) -> Vec<u8> {
    ipv6_groups(namespace, |files| files.anycast6)
}

/// `/proc/net/dev_snmp6/<dev>` (`snmp6_register_dev`). Each network namespace has a `lo`.
#[derive(Clone, Debug)]
struct DevSnmp6 {
    /// The kernel's own name of the device.
    device: String,
    /// The namespace that a lookup bound the file to.
    namespace: Option<u64>,
}

impl ProcFile for DevSnmp6 {
    fn net_ns_id(&self) -> Option<u64> {
        if self.device == "lo" {
            return None;
        }
        super::sys_net::device_net(&self.device)
    }

    fn net_view(&self, target: Option<u64>) -> Option<Arc<dyn ProcFile>> {
        Some(Arc::new(Self {
            device: self.device.clone(),
            namespace: Some(resolve_namespace(target)?.id()),
        }))
    }

    fn read(&self) -> Vec<u8> {
        let namespace = self.namespace.or_else(callers_net_ns_id);
        snmp6(namespace.unwrap_or(0), Some(&self.device))
    }
}

/// The device that the kernel calls `device` came or went.
pub(super) fn dev_snmp6_event(device: &str, present: bool) {
    let path = alloc::format!("net/dev_snmp6/{device}");
    if !present {
        let _ = super::unregister_proc(&path);
        return;
    }
    let file = DevSnmp6 {
        device: String::from(device),
        namespace: None,
    };
    register_proc(&path, Arc::new(file));
}

/// Whether `/proc/net/netstat` has a `TcpExt` column for the counter `name`.
pub fn has_tcp_ext_column(name: &str) -> bool {
    TCP_EXT_NAMES.contains(&name)
}

fn render_arp(namespace: u64) -> Vec<u8> {
    use core::fmt::Write as _;
    let mut s = String::from(
        "IP address       HW type     Flags       HW address            Mask     Device\n",
    );
    for e in arp_snapshot(namespace) {
        let _ = writeln!(
            s,
            "{:<16} 0x{:x}         0x{:x}         {:02X}:{:02X}:{:02X}:{:02X}:{:02X}:{:02X}     *        {}",
            alloc::format!("{}.{}.{}.{}", e.ip[0], e.ip[1], e.ip[2], e.ip[3]),
            // A proxy neighbour of every device has no type.
            u8::from(e.iface != "*"),
            e.flags,
            e.mac[0], e.mac[1], e.mac[2], e.mac[3], e.mac[4], e.mac[5],
            e.iface,
        );
    }
    s.into_bytes()
}

fn render_route(namespace: u64) -> Vec<u8> {
    use core::fmt::Write as _;
    let mut s = String::from(
        "Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT\n",
    );
    for r in route_snapshot(namespace) {
        // Linux uses host-endian hex per u32. Same trick as the
        // tcp file: bytes printed in reverse to match the host
        // byte order on x86.
        let dst_hex = u32::from_le_bytes(r.dst);
        let gw_hex = u32::from_le_bytes(r.gateway);
        let mask_hex = u32::from_le_bytes(r.mask);
        let _ = writeln!(
            s,
            "{}\t{:08X}\t{:08X}\t{:04X}\t{}\t{}\t{}\t{:08X}\t{}\t{}\t{}",
            r.iface,
            dst_hex,
            gw_hex,
            r.flags,
            r.refcnt,
            r.use_count,
            r.metric,
            mask_hex,
            r.mtu,
            r.window,
            r.irtt,
        );
    }
    s.into_bytes()
}

fn render_dev(namespace: u64) -> Vec<u8> {
    use core::fmt::Write as _;
    let mut s = String::from(
        "Inter-|   Receive                                                |  Transmit\n \
         face |bytes    packets errs drop fifo frame compressed multicast|bytes    packets errs drop fifo colls carrier compressed\n",
    );
    for c in iface_counters(namespace) {
        let _ = writeln!(
            s,
            "{:>6}: {:>8} {:>7} {:>4} {:>4} {:>4} {:>5} {:>10} {:>9} {:>8} {:>7} {:>4} {:>4} {:>4} {:>5} {:>7} {:>10}",
            c.name,
            c.rx_bytes, c.rx_packets, c.rx_errs, c.rx_drop,
            c.rx_fifo, c.rx_frame, c.rx_compressed, c.rx_multicast,
            c.tx_bytes, c.tx_packets, c.tx_errs, c.tx_drop,
            c.tx_fifo, c.tx_colls, c.tx_carrier, c.tx_compressed,
        );
    }
    s.into_bytes()
}

fn render_if_inet6(namespace: u64) -> Vec<u8> {
    use core::fmt::Write as _;
    let mut s = String::new();
    for a in ipv6_ifaddr_snapshot(namespace) {
        // Linux format (one line per address):
        //   <32-hex-addr> <ifindex-hex> <prefix_len-hex>
        //   <scope-hex> <flags-hex> <devname>
        let _ = writeln!(
            s,
            "{} {:02x} {:02x} {:02x} {:02x} {:>8}",
            fmt_ipv6_raw(a.addr),
            a.ifindex,
            a.prefix_len,
            a.scope,
            a.flags,
            a.iface,
        );
    }
    s.into_bytes()
}

fn render_ipv6_route(namespace: u64) -> Vec<u8> {
    use core::fmt::Write as _;
    let mut s = String::new();
    for r in ipv6_route_snapshot(namespace) {
        // Linux net/ipv6/route.c::rt6_info_format:
        //   <dst> <plen> <src> <splen> <next-hop> <metric>
        //   <ref> <use> <flags> <device>
        let _ = writeln!(
            s,
            "{} {:02x} {} {:02x} {} {:08x} {:08x} {:08x} {:08x} {:>8}",
            fmt_ipv6_raw(r.dst),
            r.dst_prefix_len,
            fmt_ipv6_raw(r.src),
            r.src_prefix_len,
            fmt_ipv6_raw(r.gateway),
            r.metric,
            r.refcnt,
            r.use_count,
            r.flags,
            r.iface,
        );
    }
    s.into_bytes()
}

/// `icmpmibmap`: the types of ICMP messages that have a name.
const ICMP_TYPES: [(&str, u16); 11] = [
    ("DestUnreachs", 3),
    ("TimeExcds", 11),
    ("ParmProbs", 12),
    ("SrcQuenchs", 4),
    ("Redirects", 5),
    ("Echos", 8),
    ("EchoReps", 0),
    ("Timestamps", 13),
    ("TimestampReps", 14),
    ("AddrMasks", 17),
    ("AddrMaskReps", 18),
];
/// Where the messages that were sent begin among [`SnmpMib::icmp_types`].
const ICMP_SENT: u16 = 0x100;

/// `icmp_put`: the lines `Icmp`.
fn icmp_put(s: &mut String, m: &SnmpMib) {
    use core::fmt::Write as _;
    let of = |kind: u16| {
        let found = m.icmp_types.iter().find(|(own, _)| *own == kind);
        found.map_or(0, |(_, n)| *n)
    };
    s.push_str("Icmp: InMsgs InErrors InCsumErrors");
    for (name, _) in ICMP_TYPES {
        let _ = write!(s, " In{name}");
    }
    s.push_str(" OutMsgs OutErrors OutRateLimitGlobal OutRateLimitHost");
    for (name, _) in ICMP_TYPES {
        let _ = write!(s, " Out{name}");
    }
    let (msgs, errors, csum) = (m.icmp_in_msgs, m.icmp_in_errors, m.icmp_in_csum_errors);
    let _ = write!(s, "\nIcmp: {msgs} {errors} {csum}");
    for (_, kind) in ICMP_TYPES {
        let _ = write!(s, " {}", of(kind));
    }
    let (msgs, errors) = (m.icmp_out_msgs, m.icmp_out_errors);
    let (global, host) = (m.icmp_out_rate_limit_global, m.icmp_out_rate_limit_host);
    let _ = write!(s, " {msgs} {errors} {global} {host}");
    for (_, kind) in ICMP_TYPES {
        let _ = write!(s, " {}", of(ICMP_SENT | kind));
    }
    s.push('\n');
}

/// `icmpmsg_put`: a line of names and one of values for each 16 types that there were
/// messages of.
fn icmpmsg_put(s: &mut String, types: &[(u16, u64)]) {
    use core::fmt::Write as _;
    for line in types.chunks(16) {
        s.push_str("IcmpMsg:");
        for (kind, _) in line {
            let way = if kind & ICMP_SENT == 0 { "In" } else { "Out" };
            let _ = write!(s, " {way}Type{}", kind & 0xff);
        }
        s.push_str("\nIcmpMsg:");
        for (_, n) in line {
            let _ = write!(s, " {n}");
        }
        s.push('\n');
    }
}

fn render_snmp(namespace: u64) -> Vec<u8> {
    use core::fmt::Write as _;
    let m = snmp_snapshot(namespace);
    let mut s = String::new();
    // IP MIB
    let _ = writeln!(
        s,
        "Ip: Forwarding DefaultTTL InReceives InHdrErrors InAddrErrors ForwDatagrams InUnknownProtos InDiscards InDelivers OutRequests OutDiscards OutNoRoutes ReasmTimeout ReasmReqds ReasmOKs ReasmFails FragOKs FragFails FragCreates OutTransmits",
    );
    let _ = writeln!(
        s,
        "Ip: {} {} {} {} {} {} {} {} {} {} {} {} {} {} {} {} {} {} {} {}",
        m.ip_forwarding,
        m.ip_default_ttl,
        m.ip_in_receives,
        m.ip_in_hdr_errors,
        m.ip_in_addr_errors,
        m.ip_forwd_datagrams,
        m.ip_in_unknown_protos,
        m.ip_in_discards,
        m.ip_in_delivers,
        m.ip_out_requests,
        m.ip_out_discards,
        m.ip_out_no_routes,
        m.ip_reasm_timeout,
        m.ip_reasm_reqds,
        m.ip_reasm_oks,
        m.ip_reasm_fails,
        m.ip_frag_oks,
        m.ip_frag_fails,
        m.ip_frag_creates,
        m.ip_out_transmits,
    );
    icmp_put(&mut s, &m);
    icmpmsg_put(&mut s, &m.icmp_types);
    // TCP MIB — 15 standard counters per RFC 1213.
    let _ = writeln!(
        s,
        "Tcp: RtoAlgorithm RtoMin RtoMax MaxConn ActiveOpens PassiveOpens AttemptFails EstabResets CurrEstab InSegs OutSegs RetransSegs InErrs OutRsts InCsumErrors",
    );
    let _ = writeln!(
        s,
        "Tcp: {} {} {} {} {} {} {} {} {} {} {} {} {} {} {}",
        m.tcp_rto_algorithm,
        m.tcp_rto_min,
        m.tcp_rto_max,
        // `snmp_seq_show_tcp_udp` prints MaxConn signed: RFC 2012's
        // "dynamic" is -1, not 18446744073709551615.
        m.tcp_max_conn as i64,
        m.tcp_active_opens,
        m.tcp_passive_opens,
        m.tcp_attempt_fails,
        m.tcp_estab_resets,
        m.tcp_curr_estab,
        m.tcp_in_segs,
        m.tcp_out_segs,
        m.tcp_retrans_segs,
        m.tcp_in_errs,
        m.tcp_out_rsts,
        m.tcp_in_csum_errors,
    );
    // UDP MIB
    let _ = writeln!(
        s,
        "Udp: InDatagrams NoPorts InErrors OutDatagrams RcvbufErrors SndbufErrors InCsumErrors IgnoredMulti MemErrors",
    );
    let _ = writeln!(
        s,
        "Udp: {} {} {} {} {} {} {} {} {}",
        m.udp_in_datagrams,
        m.udp_no_ports,
        m.udp_in_errors,
        m.udp_out_datagrams,
        m.udp_rcvbuf_errors,
        m.udp_sndbuf_errors,
        m.udp_in_csum_errors,
        m.udp_ignored_multi,
        m.udp_mem_errors,
    );
    s.into_bytes()
}

/// An address as `ct_seq_show` prints it: `%pI4`, or `%pI6` with every digit.
struct FlowAddr(IpAddr);

impl core::fmt::Display for FlowAddr {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let address = match self.0 {
            IpAddr::V4(address) => return write!(f, "{address}"),
            IpAddr::V6(address) => address,
        };
        for (index, word) in address.segments().iter().enumerate() {
            let colon = if index == 0 { "" } else { ":" };
            write!(f, "{colon}{word:04x}")?;
        }
        Ok(())
    }
}

/// `print_tuple`, for one direction of `ct`. The "ports" of an ICMP flow are
/// the type and code, and the identifier; protocols without ports show none.
fn print_tuple(s: &mut String, ct: &ConntrackSnapshot, src: (IpAddr, u16), dst: (IpAddr, u16)) {
    use core::fmt::Write as _;
    let _ = write!(s, "src={} dst={} ", FlowAddr(src.0), FlowAddr(dst.0));
    let _ = match ct.l4proto_num {
        1 | 58 => {
            let [kind, code] = src.1.to_be_bytes();
            write!(s, "type={kind} code={code} id={} ", dst.1)
        }
        // TCP, UDP, DCCP, SCTP and UDP-Lite.
        6 | 17 | 33 | 132 | 136 => write!(s, "sport={} dport={} ", src.1, dst.1),
        _ => Ok(()),
    };
}

fn render_nf_conntrack(namespace: u64) -> Vec<u8> {
    use core::fmt::Write as _;
    let mut s = String::new();
    for ct in conntrack_snapshot(namespace) {
        // Linux ref: net/netfilter/nf_conntrack_standalone.c::ct_seq_show
        let _ = write!(
            s,
            "{:<8} {} {:<8} {} {} ",
            ct.l3proto, ct.l3proto_num, ct.l4proto, ct.l4proto_num, ct.timeout,
        );
        if !ct.state.is_empty() {
            let _ = write!(s, "{} ", ct.state);
        }
        print_tuple(
            &mut s,
            &ct,
            (ct.orig_src, ct.orig_sport),
            (ct.orig_dst, ct.orig_dport),
        );
        if !ct.seen_reply {
            s.push_str("[UNREPLIED] ");
        }
        print_tuple(
            &mut s,
            &ct,
            (ct.reply_src, ct.reply_sport),
            (ct.reply_dst, ct.reply_dport),
        );
        if ct.assured {
            s.push_str("[ASSURED] ");
        }
        let _ = writeln!(s, "mark=0 use={}", ct.use_count);
    }
    s.into_bytes()
}

fn render_nf_conntrack_count(namespace: u64) -> Vec<u8> {
    let count = CONNTRACK_COUNT.get().map_or(0, |count| count(namespace));
    alloc::format!("{count}\n").into_bytes()
}

// ── Public registration ─────────────────────────────────────────

/// Selection retained until the last reference to the open table is dropped.
#[derive(Debug)]
pub enum TableNamespace {
    Initial,
    /// A namespace, the host's ids of the root its files belong to, and whether it
    /// belongs to the initial user namespace.
    Private(Arc<dyn crate::NsObject>, (u32, u32), bool),
}

impl TableNamespace {
    pub(super) fn id(&self) -> u64 {
        match self {
            Self::Initial => 0,
            Self::Private(namespace, ..) => namespace.ns_id(),
        }
    }

    pub(super) fn root(&self) -> (u32, u32) {
        match self {
            Self::Initial => (0, 0),
            Self::Private(_, root, _) => *root,
        }
    }

    /// `net->user_ns == &init_user_ns`.
    pub(super) fn is_of_host_users(&self) -> bool {
        match self {
            Self::Initial => true,
            Self::Private(_, _, host) => *host,
        }
    }
}

type NamespaceResolver = fn(Option<u64>) -> Option<TableNamespace>;
static NAMESPACE_RESOLVER: OnceLock<NamespaceResolver> = OnceLock::new();

/// Select the calling thread (None) or an outer PID/TID. A missing target has no view.
pub fn install_namespace_resolver(resolve: NamespaceResolver) {
    let _ = NAMESPACE_RESOLVER.set(resolve);
}

pub(super) fn resolve_namespace(target: Option<u64>) -> Option<TableNamespace> {
    match NAMESPACE_RESOLVER.get() {
        Some(resolve) => resolve(target),
        None => target.is_none().then_some(TableNamespace::Initial),
    }
}

/// The id of the calling thread's network namespace.
pub(super) fn callers_net_ns_id() -> Option<u64> {
    resolve_namespace(None).map(|namespace| namespace.id())
}

/// Whether the calling thread has CAP_NET_ADMIN over its own network namespace.
static NET_ADMIN: OnceLock<fn() -> bool> = OnceLock::new();

pub fn install_net_admin(is_admin: fn() -> bool) {
    let _ = NET_ADMIN.set(is_admin);
}

/// `net_ctl_permissions`: whether the calling thread is in the network namespace
/// `net_ns_id` and administers it.
pub(super) fn caller_is_net_admin(net_ns_id: u64) -> bool {
    callers_net_ns_id() == Some(net_ns_id) && NET_ADMIN.get().is_some_and(|is_admin| is_admin())
}

#[derive(Debug)]
struct NetworkTable(fn(u64) -> Vec<u8>);

impl NetworkTable {
    /// The table of `target`'s namespace, as a file with the mode `perms`.
    fn open(&self, target: Option<u64>, perms: u16) -> Option<OpenNetworkTable> {
        Some(OpenNetworkTable {
            namespace: resolve_namespace(target)?,
            render: self.0,
            contents: IrqSafeSpinLock::new(None),
            perms,
            owners: (0, 0),
        })
    }
}

impl ProcFile for NetworkTable {
    fn net_view(&self, target: Option<u64>) -> Option<Arc<dyn ProcFile>> {
        Some(Arc::new(self.open(target, 0o444)?))
    }

    fn read(&self) -> Vec<u8> {
        resolve_namespace(None).map_or_else(Vec::new, |namespace| (self.0)(namespace.id()))
    }
}

#[derive(Debug)]
struct OpenNetworkTable {
    namespace: TableNamespace,
    render: fn(u64) -> Vec<u8>,
    contents: IrqSafeSpinLock<Option<Vec<u8>>>,
    perms: u16,
    owners: (u32, u32),
}

impl ProcFile for OpenNetworkTable {
    fn perms(&self) -> u16 {
        self.perms
    }

    fn owners(&self) -> (u32, u32) {
        self.owners
    }

    fn read(&self) -> Vec<u8> {
        (self.render)(self.namespace.id())
    }

    fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<usize, crate::FsError> {
        if offset != 0 {
            if let Some(bytes) = self.contents.lock().as_ref() {
                return slice_read(bytes, offset, buf);
            }
        }
        // Render outside the cache lock because providers may acquire network or socket locks.
        let fresh = self.read();
        let mut cache = self.contents.lock();
        let bytes = if offset == 0 {
            cache.insert(fresh)
        } else {
            cache.get_or_insert(fresh)
        };
        slice_read(bytes, offset, buf)
    }
}

/// Register a network table at its procfs registry path (e.g. `net/unix`).
pub fn register_table(path: &str, render: fn(u64) -> Vec<u8>) {
    let _shared = narf_lib::shared_alloc::SharedAllocScope::enter();
    register_proc(path, Arc::new(NetworkTable(render)));
}

/// A network table only its owner reads (`proc_create_net(..., S_IFREG |
/// 0600, ...)`, e.g. `/proc/net/vlan/config`).
#[derive(Debug)]
struct PrivateNetworkTable(NetworkTable);

impl ProcFile for PrivateNetworkTable {
    fn net_view(&self, target: Option<u64>) -> Option<Arc<dyn ProcFile>> {
        Some(Arc::new(self.0.open(target, self.perms())?))
    }

    fn read(&self) -> Vec<u8> {
        self.0.read()
    }

    fn perms(&self) -> u16 {
        0o600
    }
}

/// [`register_table`] for a mode-0600 table.
pub fn register_private_table(path: &str, render: fn(u64) -> Vec<u8>) {
    let _shared = narf_lib::shared_alloc::SharedAllocScope::enter();
    register_proc(path, Arc::new(PrivateNetworkTable(NetworkTable(render))));
}

/// `/proc/net/nf_conntrack` (`nf_conntrack_standalone_init_proc`): 0440, and
/// the network namespace's own root has it.
#[derive(Debug)]
struct ConntrackTable;

impl ProcFile for ConntrackTable {
    fn net_view(&self, target: Option<u64>) -> Option<Arc<dyn ProcFile>> {
        let mut table = NetworkTable(render_nf_conntrack).open(target, self.perms())?;
        table.owners = table.namespace.root();
        Some(Arc::new(table))
    }

    fn read(&self) -> Vec<u8> {
        NetworkTable(render_nf_conntrack).read()
    }

    fn perms(&self) -> u16 {
        0o440
    }
}

/// A per-device network table rendered by name (e.g.
/// `/proc/net/bonding/<dev>`, `bond_procfs.c`): the render fn
/// receives the device name captured at registration. It is in the
/// `/proc/net` of the device's namespace only.
#[derive(Debug)]
struct NamedTable {
    name: String,
    net_ns_id: u64,
    render: fn(&str) -> String,
}

impl ProcFile for NamedTable {
    fn net_ns_id(&self) -> Option<u64> {
        Some(self.net_ns_id)
    }

    fn read(&self) -> Vec<u8> {
        (self.render)(&self.name).into_bytes()
    }
}

/// Register the table of device `name` in namespace `net_ns_id` at `path`
/// (registry path, e.g. `net/bonding/bond0`).
pub fn register_named_table(path: &str, name: &str, net_ns_id: u64, render: fn(&str) -> String) {
    let _shared = narf_lib::shared_alloc::SharedAllocScope::enter();
    register_proc(
        path,
        Arc::new(NamedTable {
            name: String::from(name),
            net_ns_id,
            render,
        }),
    );
}

/// Remove a named per-device table registered at `path`.
pub fn unregister_named_table(path: &str) {
    let _ = super::unregister_proc(path);
}

/// Register every /proc/net/* file. Called from a single boot-time
/// initcall so the files appear together. Idempotent — repeated
/// calls just replace the old `Arc<dyn ProcFile>` handles.
pub fn register_all() {
    register_table("net/tcp", render_tcp);
    register_table("net/udp", render_udp);
    register_table("net/raw", render_raw);
    register_table("net/tcp6", render_tcp6);
    register_table("net/udp6", render_udp6);
    register_table("net/raw6", render_raw6);
    register_table("net/arp", render_arp);
    register_table("net/route", render_route);
    register_table("net/dev", render_dev);
    register_table("net/if_inet6", render_if_inet6);
    register_table("net/ipv6_route", render_ipv6_route);
    register_table("net/igmp", render_igmp);
    register_table("net/mcfilter", render_mcfilter);
    register_table("net/igmp6", render_igmp6);
    register_table("net/mcfilter6", render_mcfilter6);
    register_table("net/anycast6", render_anycast6);
    register_table("net/snmp", render_snmp);
    register_table("net/netstat", render_netstat);
    register_table("net/snmp6", render_snmp6);
    dev_snmp6_event("lo", true);
    register_table("net/sockstat", render_sockstat);
    register_table("net/sockstat6", render_sockstat6);
    register_proc("net/nf_conntrack", Arc::new(ConntrackTable));
    register_table(
        "sys/net/netfilter/nf_conntrack_count",
        render_nf_conntrack_count,
    );
}

// ── Tests ───────────────────────────────────────────────────────

use narf_kernel_test::{kernel_test_in, TestResult};

/// Helper: install a TCP-snapshot hook, with no IPv6 connection beside it, render
/// /proc/net/tcp, then uninstall. Restoring the hooks between tests keeps the
/// global state clean.
fn install_tcp_then<F: FnOnce() -> bool>(snap: Vec<TcbSnapshot>, f: F) -> bool {
    // We can't capture the Vec in a fn pointer, so we stash a
    // static slot the hook reads from.
    static FAKE_TCP: IrqSafeSpinLock<Vec<TcbSnapshot>> = IrqSafeSpinLock::new(Vec::new());
    *FAKE_TCP.lock() = snap;
    fn fake_tcp_fn(_: u64) -> Vec<TcbSnapshot> {
        FAKE_TCP.lock().clone()
    }
    fn no_tcp6_fn(_: u64) -> Vec<Tcb6Snapshot> {
        Vec::new()
    }
    let prev = TCP_HOOK.swap(fake_tcp_fn as usize, Ordering::AcqRel);
    let prev6 = TCP6_HOOK.swap(no_tcp6_fn as usize, Ordering::AcqRel);
    let ok = f();
    TCP_HOOK.store(prev, Ordering::Release);
    TCP6_HOOK.store(prev6, Ordering::Release);
    ok
}

fn smoke_tcp_one_socket_emits_one_line() -> TestResult {
    register_all();
    let snap = alloc::vec![TcbSnapshot {
        row: TcpRow::Socket,
        local_addr: [127, 0, 0, 1],
        local_port: 80,
        remote_addr: [0, 0, 0, 0],
        remote_port: 0,
        state_code: 0x0A, // LISTEN
        tx_queue: 0,
        rx_queue: 0,
        retrnsmt: 0,
        timer_active: 0,
        timer_expires: 0,
        probes_out: 0,
        rto: 100,
        ack_timeout: 0,
        ack_mode: 0,
        snd_cwnd: 10,
        snd_ssthresh: -1,
        uid: 0,
        timeout: 0,
        inode: 0,
    }];
    let ok = install_tcp_then(snap, || {
        let body = render_tcp(0);
        let text = core::str::from_utf8(&body).unwrap_or("");
        text.lines().count() == 2 && text.lines().next().unwrap().contains("sl")
    });
    if ok {
        TestResult::Pass
    } else {
        TestResult::Fail("tcp file format wrong with 1 socket")
    }
}
kernel_test_in!("filesystem/procfs/net", smoke_tcp_one_socket_emits_one_line);

fn smoke_tcp_linux_timer_and_tail_columns() -> TestResult {
    let snap = alloc::vec![TcbSnapshot {
        row: TcpRow::Socket,
        local_addr: [10, 0, 0, 1],
        local_port: 0x1234,
        remote_addr: [10, 0, 0, 2],
        remote_port: 0x5678,
        state_code: 0x01,
        tx_queue: 0x11,
        rx_queue: 0x22,
        retrnsmt: 3,
        timer_active: 1,
        timer_expires: 0x44,
        probes_out: 5,
        rto: 100,
        ack_timeout: 4,
        ack_mode: 33,
        snd_cwnd: 10,
        snd_ssthresh: 7,
        uid: 42,
        timeout: 5,
        inode: 99,
    }];
    let ok = install_tcp_then(snap, || {
        let body = render_tcp(0);
        let row = core::str::from_utf8(&body)
            .unwrap_or("")
            .lines()
            .nth(1)
            .unwrap_or("");
        row.contains("0100000A:1234 0200000A:5678 01 00000011:00000022 01:00000044 00000003")
            && row.contains("   42        5 99 2 0000000000000000")
            && row.ends_with("     100        4 33    10     7")
    });
    if ok {
        TestResult::Pass
    } else {
        TestResult::Fail("tcp Linux timer/tail columns mismatch")
    }
}
kernel_test_in!(
    "filesystem/procfs/net",
    smoke_tcp_linux_timer_and_tail_columns
);

/// The rows of a half-open connection and of one in TIME-WAIT end after the
/// reference count, and `sockstat` counts neither as a socket.
fn smoke_tcp_rows_without_a_socket() -> TestResult {
    let row = |row, state_code, timer_active| TcbSnapshot {
        row,
        local_addr: [10, 0, 0, 1],
        local_port: 80,
        remote_addr: [10, 0, 0, 2],
        remote_port: 0x5678,
        state_code,
        tx_queue: 0,
        rx_queue: 0,
        retrnsmt: 1,
        timer_active,
        timer_expires: 0x44,
        probes_out: 0,
        rto: 100,
        ack_timeout: 0,
        ack_mode: 0,
        snd_cwnd: 10,
        snd_ssthresh: -1,
        uid: 42,
        timeout: 0,
        inode: 0,
    };
    let snap = alloc::vec![
        row(TcpRow::Request, 3, 1),
        row(TcpRow::TimeWait, 6, 3),
        row(TcpRow::Socket, 1, 0),
    ];
    let ok = install_tcp_then(snap, || {
        let body = render_tcp(0);
        let text = core::str::from_utf8(&body).unwrap_or("");
        let ends = [
            " 03 00000000:00000000 01:00000044 00000001    42        0 0 0 0000000000000000",
            " 06 00000000:00000000 03:00000044 00000001    42        0 0 3 0000000000000000",
            "    10    -1",
        ];
        let rows = text.lines().skip(1);
        let sockstat = render_sockstat(0);
        let sockstat = core::str::from_utf8(&sockstat).unwrap_or("");
        rows.zip(ends)
            .filter(|(row, end)| row.ends_with(end))
            .count()
            == 3
            && sockstat.contains("\nTCP: inuse 1 orphan ")
            && sockstat.contains(" tw 1 alloc ")
    });
    if ok {
        TestResult::Pass
    } else {
        TestResult::Fail("a row of /proc/net/tcp without a socket looks otherwise")
    }
}
kernel_test_in!("filesystem/procfs/net", smoke_tcp_rows_without_a_socket);

fn smoke_tcp_address_hex_little_endian() -> TestResult {
    // 127.0.0.1:80 should render as 0100007F:0050.
    let s = fmt_ipv4_port([127, 0, 0, 1], 80);
    if s == "0100007F:0050" {
        TestResult::Pass
    } else {
        TestResult::Fail("ipv4 hex encoding mismatch")
    }
}
kernel_test_in!("filesystem/procfs/net", smoke_tcp_address_hex_little_endian);

fn smoke_sockstat_linux_shape_and_counts() -> TestResult {
    let snap = alloc::vec![TcbSnapshot {
        row: TcpRow::Socket,
        local_addr: [0; 4],
        local_port: 80,
        remote_addr: [0; 4],
        remote_port: 0,
        state_code: 0x0A,
        tx_queue: 0,
        rx_queue: 0,
        retrnsmt: 0,
        timer_active: 0,
        timer_expires: 0,
        probes_out: 0,
        rto: 100,
        ack_timeout: 0,
        ack_mode: 0,
        snd_cwnd: 10,
        snd_ssthresh: -1,
        uid: 0,
        timeout: 0,
        inode: 0,
    }];
    let ok = install_tcp_then(snap, || {
        let body = render_sockstat(0);
        let text = core::str::from_utf8(&body).unwrap_or("");
        let line = |name: &str| -> Vec<&str> {
            text.lines()
                .find(|line| line.starts_with(name))
                .map_or_else(Vec::new, |line| line.split_whitespace().collect())
        };
        // What the machine has beside this connection is counted too.
        text.starts_with("sockets: used ")
            && matches!(
                line("TCP: ")[..],
                [
                    _,
                    "inuse",
                    "1",
                    "orphan",
                    _,
                    "tw",
                    "0",
                    "alloc",
                    _,
                    "mem",
                    _
                ]
            )
            && matches!(line("UDP: ")[..], [_, "inuse", _, "mem", _])
            && text.contains("UDPLITE: inuse 0\n")
            && matches!(line("FRAG: ")[..], [_, "inuse", _, "memory", _])
    });
    if ok {
        TestResult::Pass
    } else {
        TestResult::Fail("sockstat Linux shape/count mismatch")
    }
}
kernel_test_in!(
    "filesystem/procfs/net",
    smoke_sockstat_linux_shape_and_counts
);

/// A counter stands under its own column, and a failed connect is no
/// `TCPTimeouts`.
fn smoke_netstat_places_tcp_ext_counters() -> TestResult {
    let rows = render_tcp_ext(&[("TCPLossProbes", 7), ("TCPSpuriousRTOs", 3)]);
    let mut lines = rows.lines();
    let (Some(names), Some(values)) = (lines.next(), lines.next()) else {
        return TestResult::Fail("want a header and a value row");
    };
    let mut pairs = names.split(' ').zip(values.split(' ')).skip(1);
    let wrong = pairs.any(|(name, value)| {
        value
            != match name {
                "TCPLossProbes" => "7",
                "TCPSpuriousRTOs" => "3",
                _ => "0",
            }
    });
    if wrong || names.split(' ').count() != TCP_EXT_NAMES.len() + 1 {
        return TestResult::Fail("a TcpExt counter is under another column");
    }
    TestResult::Pass
}
kernel_test_in!(
    "filesystem/procfs/net",
    smoke_netstat_places_tcp_ext_counters
);

fn smoke_netstat_has_paired_linux_mib_rows() -> TestResult {
    let body = render_netstat(0);
    let text = core::str::from_utf8(&body).unwrap_or("");
    let lines: Vec<&str> = text.lines().collect();
    let paired = lines.chunks_exact(2).all(|pair| {
        pair[0].split_whitespace().count() == pair[1].split_whitespace().count()
            && pair[0].split(':').next() == pair[1].split(':').next()
    });
    if lines.len() == 6 && paired {
        TestResult::Pass
    } else {
        TestResult::Fail("netstat MIB header/value rows are not positional pairs")
    }
}
kernel_test_in!(
    "filesystem/procfs/net",
    smoke_netstat_has_paired_linux_mib_rows
);

fn smoke_snmp6_uses_one_counter_per_line() -> TestResult {
    let body = render_snmp6(0);
    let text = core::str::from_utf8(&body).unwrap_or("");
    if text
        .lines()
        .all(|line| line.split_whitespace().count() == 2)
        && text.contains("Ip6InReceives")
        && text.contains("Udp6OutDatagrams")
    {
        TestResult::Pass
    } else {
        TestResult::Fail("snmp6 counter layout mismatch")
    }
}
kernel_test_in!(
    "filesystem/procfs/net",
    smoke_snmp6_uses_one_counter_per_line
);

fn smoke_tcp6_address_is_32_hex_digits() -> TestResult {
    let mut addr = [0u8; 16];
    addr[15] = 1; // ::1
    let s = fmt_ipv6_port(addr, 8080);
    // 32 hex digits + ":" + 4 hex digits = 37 chars.
    if s.len() == 37 && s.contains(':') {
        TestResult::Pass
    } else {
        TestResult::Fail("ipv6 hex encoding wrong length")
    }
}
kernel_test_in!("filesystem/procfs/net", smoke_tcp6_address_is_32_hex_digits);

fn smoke_udp_two_sockets_two_lines() -> TestResult {
    register_all();
    static FAKE_UDP: IrqSafeSpinLock<Vec<UdpSocketSnapshot>> = IrqSafeSpinLock::new(Vec::new());
    *FAKE_UDP.lock() = alloc::vec![
        UdpSocketSnapshot {
            local_addr: [0, 0, 0, 0],
            local_port: 53,
            remote_addr: [0, 0, 0, 0],
            remote_port: 0,
            state_code: 7,
            tx_queue: 0,
            rx_queue: 0,
            uid: 0,
            inode: 0,
            drops: 0,
        },
        UdpSocketSnapshot {
            local_addr: [0, 0, 0, 0],
            local_port: 67,
            remote_addr: [0, 0, 0, 0],
            remote_port: 0,
            state_code: 7,
            tx_queue: 0,
            rx_queue: 0,
            uid: 0,
            inode: 0,
            drops: 7,
        },
    ];
    fn fake_udp_fn(_: u64) -> Vec<UdpSocketSnapshot> {
        FAKE_UDP.lock().clone()
    }
    let prev = UDP_HOOK.swap(fake_udp_fn as usize, Ordering::AcqRel);
    let body = render_udp(0);
    UDP_HOOK.store(prev, Ordering::Release);
    let text = core::str::from_utf8(&body).unwrap_or("");
    let drops = |line: &str| line.split_whitespace().last() == Some("7");
    if text.lines().count() == 3 && text.lines().last().is_some_and(drops) {
        TestResult::Pass
    } else {
        TestResult::Fail("udp file did not emit 2 data lines with their drops + header")
    }
}
kernel_test_in!("filesystem/procfs/net", smoke_udp_two_sockets_two_lines);

fn smoke_arp_one_entry_parses_through_regex() -> TestResult {
    static FAKE_ARP: IrqSafeSpinLock<Vec<ArpSnapshot>> = IrqSafeSpinLock::new(Vec::new());
    *FAKE_ARP.lock() = alloc::vec![ArpSnapshot {
        ip: [192, 168, 1, 1],
        mac: [0x00, 0x11, 0x22, 0x33, 0x44, 0x55],
        iface: String::from("eth0"),
        flags: 2,
    }];
    fn fake_arp_fn(_: u64) -> Vec<ArpSnapshot> {
        FAKE_ARP.lock().clone()
    }
    let prev = ARP_HOOK.swap(fake_arp_fn as usize, Ordering::AcqRel);
    let body = render_arp(0);
    ARP_HOOK.store(prev, Ordering::Release);
    let text = core::str::from_utf8(&body).unwrap_or("");
    let ok = text.contains("192.168.1.1")
        && text.contains("00:11:22:33:44:55")
        && text.contains("eth0")
        && text.contains("0x2");
    if ok {
        TestResult::Pass
    } else {
        TestResult::Fail("arp line missing expected fields")
    }
}
kernel_test_in!(
    "filesystem/procfs/net",
    smoke_arp_one_entry_parses_through_regex
);

fn smoke_route_hex_destination_gateway() -> TestResult {
    static FAKE_ROUTE: IrqSafeSpinLock<Vec<RouteSnapshot>> = IrqSafeSpinLock::new(Vec::new());
    *FAKE_ROUTE.lock() = alloc::vec![RouteSnapshot {
        iface: String::from("eth0"),
        dst: [0, 0, 0, 0],
        gateway: [192, 168, 1, 1],
        flags: 0x0003, // UP | GATEWAY
        refcnt: 0,
        use_count: 0,
        metric: 0,
        mask: [0, 0, 0, 0],
        mtu: 1500,
        window: 0,
        irtt: 0,
    }];
    fn fake_route_fn(_: u64) -> Vec<RouteSnapshot> {
        FAKE_ROUTE.lock().clone()
    }
    let prev = ROUTE_HOOK.swap(fake_route_fn as usize, Ordering::AcqRel);
    let body = render_route(0);
    ROUTE_HOOK.store(prev, Ordering::Release);
    let text = core::str::from_utf8(&body).unwrap_or("");
    // Destination is 0.0.0.0 → 00000000.
    // Gateway is 192.168.1.1 → 0101A8C0 in little-endian u32 hex.
    let ok = text.contains("eth0") && text.contains("00000000") && text.contains("0101A8C0");
    if ok {
        TestResult::Pass
    } else {
        TestResult::Fail("route hex fields mismatch")
    }
}
kernel_test_in!("filesystem/procfs/net", smoke_route_hex_destination_gateway);

fn smoke_dev_per_iface_counter_line() -> TestResult {
    static FAKE_DEV: IrqSafeSpinLock<Vec<IfaceCounterSnapshot>> = IrqSafeSpinLock::new(Vec::new());
    *FAKE_DEV.lock() = alloc::vec![IfaceCounterSnapshot {
        name: String::from("eth0"),
        rx_bytes: 123456,
        rx_packets: 1234,
        rx_errs: 0,
        rx_drop: 0,
        rx_fifo: 0,
        rx_frame: 0,
        rx_compressed: 0,
        rx_multicast: 0,
        tx_bytes: 789012,
        tx_packets: 789,
        tx_errs: 0,
        tx_drop: 0,
        tx_fifo: 0,
        tx_colls: 0,
        tx_carrier: 0,
        tx_compressed: 0,
    }];
    fn fake_fn(_: u64) -> Vec<IfaceCounterSnapshot> {
        FAKE_DEV.lock().clone()
    }
    let prev = IFACE_COUNTERS_HOOK.swap(fake_fn as usize, Ordering::AcqRel);
    let body = render_dev(0);
    IFACE_COUNTERS_HOOK.store(prev, Ordering::Release);
    let text = core::str::from_utf8(&body).unwrap_or("");
    if text.contains("eth0") && text.contains("123456") && text.contains("789012") {
        TestResult::Pass
    } else {
        TestResult::Fail("dev counters missing")
    }
}
kernel_test_in!("filesystem/procfs/net", smoke_dev_per_iface_counter_line);

fn smoke_if_inet6_link_local_and_global() -> TestResult {
    static FAKE_IFADDR: IrqSafeSpinLock<Vec<Ipv6IfAddrSnapshot>> = IrqSafeSpinLock::new(Vec::new());
    let mut ll = [0u8; 16];
    ll[0] = 0xfe;
    ll[1] = 0x80;
    ll[15] = 0x01;
    let mut gl = [0u8; 16];
    gl[0] = 0x20;
    gl[1] = 0x01;
    gl[15] = 0x02;
    *FAKE_IFADDR.lock() = alloc::vec![
        Ipv6IfAddrSnapshot {
            iface: String::from("eth0"),
            addr: ll,
            ifindex: 2,
            prefix_len: 0x40,
            scope: 0x20,
            flags: 0x80,
        },
        Ipv6IfAddrSnapshot {
            iface: String::from("eth0"),
            addr: gl,
            ifindex: 2,
            prefix_len: 0x40,
            scope: 0x00,
            flags: 0x80,
        },
    ];
    fn fake_fn(_: u64) -> Vec<Ipv6IfAddrSnapshot> {
        FAKE_IFADDR.lock().clone()
    }
    let prev = IPV6_IFADDR_HOOK.swap(fake_fn as usize, Ordering::AcqRel);
    let body = render_if_inet6(0);
    IPV6_IFADDR_HOOK.store(prev, Ordering::Release);
    let text = core::str::from_utf8(&body).unwrap_or("");
    let two_lines = text.lines().count() == 2;
    let has_ll = text.contains("fe80");
    let has_global = text.contains("20010000");
    if two_lines && has_ll && has_global {
        TestResult::Pass
    } else {
        TestResult::Fail("if_inet6 missing link-local + global lines")
    }
}
kernel_test_in!(
    "filesystem/procfs/net",
    smoke_if_inet6_link_local_and_global
);

fn smoke_snmp_tcp_has_15_standard_counters() -> TestResult {
    let body = render_snmp(0);
    let text = core::str::from_utf8(&body).unwrap_or("");
    // The Tcp: header line names 15 counters.
    let tcp_header = text.lines().find(|l| l.starts_with("Tcp: RtoAlgorithm"));
    match tcp_header {
        Some(line) => {
            let names = line.split_whitespace().skip(1).count();
            if names == 15 {
                TestResult::Pass
            } else {
                TestResult::Fail("tcp MIB does not have 15 counters")
            }
        }
        None => TestResult::Fail("snmp file missing Tcp: header"),
    }
}
kernel_test_in!(
    "filesystem/procfs/net",
    smoke_snmp_tcp_has_15_standard_counters
);

/// `icmp_put`: a value for each name, those of the limits behind the errors that were not sent.
fn smoke_snmp_icmp_has_the_limits_of_its_messages() -> TestResult {
    let body = render_snmp(0);
    let text = core::str::from_utf8(&body).unwrap_or("");
    let mut lines = text.lines().filter(|line| line.starts_with("Icmp: "));
    let (Some(names), Some(values)) = (lines.next(), lines.next()) else {
        return TestResult::Fail("snmp has no Icmp lines");
    };
    let in_order = names.starts_with("Icmp: InMsgs InErrors InCsumErrors InDestUnreachs ")
        && names
            .contains(" OutMsgs OutErrors OutRateLimitGlobal OutRateLimitHost OutDestUnreachs ");
    if in_order && names.split(' ').count() == values.split(' ').count() {
        TestResult::Pass
    } else {
        TestResult::Fail("the Icmp lines of snmp are not those of Linux")
    }
}
kernel_test_in!(
    "filesystem/procfs/net",
    smoke_snmp_icmp_has_the_limits_of_its_messages
);

/// `netstat_seq_show`: every column of `IpExt`, in the order of v7.4.
fn netstat_has_all_of_ip_ext() -> TestResult {
    let mut values = [0; 18];
    (values[0], values[6], values[17]) = (3, 1500, 1);
    let wanted = "IpExt: InNoRoutes InTruncatedPkts InMcastPkts OutMcastPkts InBcastPkts \
                  OutBcastPkts InOctets OutOctets InMcastOctets OutMcastOctets InBcastOctets \
                  OutBcastOctets InCsumErrors InNoECTPkts InECT1Pkts InECT0Pkts InCEPkts \
                  ReasmOverlaps\nIpExt: 3 0 0 0 0 0 1500 0 0 0 0 0 0 0 0 0 0 1\n";
    if render_ip_ext(&values) != wanted {
        return TestResult::Fail("the line IpExt is not that of Linux");
    }
    TestResult::Pass
}
kernel_test_in!("filesystem/procfs/net", netstat_has_all_of_ip_ext);

/// `icmp_put`, `icmpmsg_put`: a type with a name is counted under it, and each type that there
/// were messages of by its number, 16 of them on a line.
fn snmp_has_icmp_messages_by_their_type() -> TestResult {
    let mut mib = SnmpMib {
        icmp_in_msgs: 5,
        icmp_out_msgs: 3,
        icmp_types: alloc::vec![(0, 1), (8, 4), (ICMP_SENT, 3)],
        ..SnmpMib::default()
    };
    let mut lines = String::new();
    icmp_put(&mut lines, &mib);
    let wanted = "\nIcmp: 5 0 0 0 0 0 0 0 4 1 0 0 0 0 3 0 0 0 0 0 0 0 0 0 3 0 0 0 0\n";
    if !lines.ends_with(wanted) {
        return TestResult::Fail("a type of ICMP messages is not under its name");
    }
    lines.clear();
    icmpmsg_put(&mut lines, &mib.icmp_types);
    if lines != "IcmpMsg: InType0 InType8 OutType0\nIcmpMsg: 1 4 3\n" {
        return TestResult::Fail("ICMP messages are not counted by their type");
    }
    mib.icmp_types = (0..17).map(|kind| (kind, 1)).collect();
    lines.clear();
    icmpmsg_put(&mut lines, &mib.icmp_types);
    if lines.lines().count() != 4 || !lines.ends_with("IcmpMsg: InType16\nIcmpMsg: 1\n") {
        return TestResult::Fail("more than 16 types are on a line");
    }
    lines.clear();
    icmpmsg_put(&mut lines, &[]);
    if !lines.is_empty() {
        return TestResult::Fail("there are lines without messages");
    }
    TestResult::Pass
}
kernel_test_in!(
    "filesystem/procfs/net",
    snmp_has_icmp_messages_by_their_type
);

/// The lines are those of Linux, to the space.
fn smoke_nf_conntrack_one_entry_one_line() -> TestResult {
    static FAKE_CT: IrqSafeSpinLock<Vec<ConntrackSnapshot>> = IrqSafeSpinLock::new(Vec::new());
    let flow = ConntrackSnapshot {
        l3proto: "ipv4",
        l3proto_num: 2,
        l4proto: "tcp",
        l4proto_num: 6,
        timeout: 431999,
        state: "ESTABLISHED",
        orig_src: IpAddr::from([10, 0, 0, 5]),
        orig_dst: IpAddr::from([8, 8, 8, 8]),
        orig_sport: 42000,
        orig_dport: 80,
        reply_src: IpAddr::from([8, 8, 8, 8]),
        reply_dst: IpAddr::from([203, 0, 113, 7]),
        reply_sport: 80,
        reply_dport: 32768,
        seen_reply: true,
        assured: true,
        use_count: 2,
    };
    let us = [0xfd00, 0, 0, 0, 0, 0, 0, 1u16];
    let flow6 = ConntrackSnapshot {
        l3proto: "ipv6",
        l3proto_num: 10,
        orig_src: IpAddr::from(us),
        reply_dst: IpAddr::from(us),
        assured: false,
        ..flow.clone()
    };
    // An Echo Request that nobody answered yet.
    let ping = ConntrackSnapshot {
        l4proto: "icmp",
        l4proto_num: 1,
        timeout: 29,
        state: "NEW",
        orig_sport: 8 << 8,
        orig_dport: 77,
        reply_sport: 0,
        reply_dport: 77,
        seen_reply: false,
        assured: false,
        ..flow.clone()
    };
    *FAKE_CT.lock() = alloc::vec![flow, flow6, ping];
    fn fake_fn(_: u64) -> Vec<ConntrackSnapshot> {
        FAKE_CT.lock().clone()
    }
    let prev = CONNTRACK_HOOK.swap(fake_fn as usize, Ordering::AcqRel);
    let body = render_nf_conntrack(0);
    CONNTRACK_HOOK.store(prev, Ordering::Release);
    let text = core::str::from_utf8(&body).unwrap_or("");
    // As `ct_seq_show` prints them.
    let expected = "\
ipv4     2 tcp      6 431999 ESTABLISHED src=10.0.0.5 dst=8.8.8.8 sport=42000 dport=80 \
src=8.8.8.8 dst=203.0.113.7 sport=80 dport=32768 [ASSURED] mark=0 use=2
ipv6     10 tcp      6 431999 ESTABLISHED \
src=fd00:0000:0000:0000:0000:0000:0000:0001 dst=8.8.8.8 sport=42000 dport=80 \
src=8.8.8.8 dst=fd00:0000:0000:0000:0000:0000:0000:0001 sport=80 dport=32768 mark=0 use=2
ipv4     2 icmp     1 29 src=10.0.0.5 dst=8.8.8.8 type=8 code=0 id=77 [UNREPLIED] \
src=8.8.8.8 dst=203.0.113.7 type=0 code=0 id=77 mark=0 use=2
";
    let ok = text == expected;
    if ok {
        TestResult::Pass
    } else {
        TestResult::Fail("nf_conntrack format mismatch")
    }
}
kernel_test_in!(
    "filesystem/procfs/net",
    smoke_nf_conntrack_one_entry_one_line
);

fn smoke_ipv6_route_default_line() -> TestResult {
    static FAKE_R: IrqSafeSpinLock<Vec<Ipv6RouteSnapshot>> = IrqSafeSpinLock::new(Vec::new());
    *FAKE_R.lock() = alloc::vec![Ipv6RouteSnapshot {
        dst: [0; 16],
        dst_prefix_len: 0,
        src: [0; 16],
        src_prefix_len: 0,
        gateway: {
            let mut g = [0u8; 16];
            g[0] = 0xfe;
            g[1] = 0x80;
            g[15] = 0x01;
            g
        },
        metric: 1024,
        refcnt: 0,
        use_count: 0,
        flags: 0x00000001,
        iface: String::from("eth0"),
    }];
    fn fake_fn(_: u64) -> Vec<Ipv6RouteSnapshot> {
        FAKE_R.lock().clone()
    }
    let prev = IPV6_ROUTE_HOOK.swap(fake_fn as usize, Ordering::AcqRel);
    let body = render_ipv6_route(0);
    IPV6_ROUTE_HOOK.store(prev, Ordering::Release);
    let text = core::str::from_utf8(&body).unwrap_or("");
    let ok = text.contains("eth0") && text.contains("fe80");
    if ok {
        TestResult::Pass
    } else {
        TestResult::Fail("ipv6_route default route missing")
    }
}
kernel_test_in!("filesystem/procfs/net", smoke_ipv6_route_default_line);

fn smoke_proc_net_tcp_resolves_through_vfs() -> TestResult {
    use crate::procfs::ProcFs;
    use crate::{bootstrap_mount_authority, registry, resolve_async};

    register_all();
    let auth = bootstrap_mount_authority();
    // Mount under a unique test path to avoid clashing with the
    // boot-time mount.
    let path = "/smoke-procnet-tcp";
    let handle = match registry().mount(&auth, path, ProcFs) {
        Ok(h) => h,
        Err(_) => return TestResult::Fail("procfs mount failed"),
    };
    // Resolve /proc/net/tcp through the FsRegistry → resolve_async.
    let result = registry()
        .resolve_absolute(&alloc::format!("{}/net/tcp", path), |fs, rel| {
            let root = fs.root();
            let fut = resolve_async(root, rel);
            super::poll_once(fut)
        })
        .flatten();
    let _ = registry().unmount(&handle, path);
    match result {
        Some(Ok(_)) => TestResult::Pass,
        _ => TestResult::Fail("/proc/net/tcp did not resolve through VFS"),
    }
}
kernel_test_in!(
    "filesystem/procfs/net",
    smoke_proc_net_tcp_resolves_through_vfs
);

fn smoke_proc_net_dir_lists_all_registered_files() -> TestResult {
    use crate::DirOps;
    register_all();
    let dir = super::ProcDynamicDir {
        path_components: alloc::vec![String::from("net")],
    };
    let names: Vec<String> = dir.iter().map(|e| String::from(e.name)).collect();
    let needed = [
        "tcp",
        "udp",
        "raw",
        "tcp6",
        "udp6",
        "raw6",
        "arp",
        "route",
        "dev",
        "if_inet6",
        "ipv6_route",
        "igmp",
        "mcfilter",
        "igmp6",
        "mcfilter6",
        "anycast6",
        "snmp",
        "netstat",
        "snmp6",
        "sockstat",
        "sockstat6",
        "nf_conntrack",
    ];
    let all_present = needed.iter().all(|n| names.iter().any(|m| m == n));
    if all_present {
        TestResult::Pass
    } else {
        TestResult::Fail("/proc/net iter missing one of the registered files")
    }
}
kernel_test_in!(
    "filesystem/procfs/net",
    smoke_proc_net_dir_lists_all_registered_files
);

/// A per-device file such as `/proc/net/bonding/<bond>` is in the
/// `/proc/net` of its device's namespace only.
fn smoke_proc_net_device_file_stays_in_its_namespace() -> TestResult {
    use crate::DirOps;
    const OWN: &str = "smoke-own";
    const OTHER: &str = "smoke-other";
    let Some(here) = callers_net_ns_id() else {
        return TestResult::Fail("the test has no network namespace");
    };
    let path = |name: &str| alloc::format!("net/bonding/{name}");
    register_named_table(&path(OWN), OWN, here, |_| String::new());
    register_named_table(&path(OTHER), OTHER, here + 1, |_| String::new());
    let dir = super::ProcDynamicDir {
        path_components: alloc::vec![String::from("net"), String::from("bonding")],
    };
    let listed = |name: &str| dir.iter().any(|entry| entry.name == name);
    let own = listed(OWN) && dir.lookup(OWN).is_some();
    let other = listed(OTHER) || dir.lookup(OTHER).is_some();
    unregister_named_table(&path(OWN));
    unregister_named_table(&path(OTHER));
    if !own {
        return TestResult::Fail("a device of this namespace has no file");
    }
    if other {
        return TestResult::Fail("a device of another namespace has a file here");
    }
    TestResult::Pass
}
kernel_test_in!(
    "filesystem/procfs/net",
    smoke_proc_net_device_file_stays_in_its_namespace
);

/// A table looked up in `/proc/net` has the mode it was registered with.
fn smoke_network_tables_keep_their_mode() -> TestResult {
    use crate::DirOps;
    fn nothing(_: u64) -> Vec<u8> {
        Vec::new()
    }
    register_all();
    register_private_table("net/private_smoke", nothing);
    let dir = crate::procfs::ProcDynamicDir {
        path_components: alloc::vec![String::from("net")],
    };
    let modes = ["tcp", "nf_conntrack", "private_smoke"]
        .map(|name| dir.lookup(name).map(|file| file.stat().mode.perms));
    let _ = crate::procfs::unregister_proc("net/private_smoke");
    if modes == [Some(0o444), Some(0o440), Some(0o600)] {
        TestResult::Pass
    } else {
        TestResult::Fail("a network table shows another mode than its own")
    }
}
kernel_test_in!(
    "filesystem/procfs/net",
    smoke_network_tables_keep_their_mode
);

fn smoke_subsystem_can_unregister_file() -> TestResult {
    use super::{lookup_registry, register_proc, unregister_proc, ProcNodeSnapshot};
    #[derive(Debug)]
    struct EmptyFile;
    impl ProcFile for EmptyFile {
        fn read(&self) -> Vec<u8> {
            Vec::new()
        }
    }
    register_proc("net/hotplug_smoke", Arc::new(EmptyFile));
    let before = matches!(
        lookup_registry(&["net", "hotplug_smoke"]),
        Some(ProcNodeSnapshot::File(_))
    );
    let removed = unregister_proc("net/hotplug_smoke");
    let after = matches!(
        lookup_registry(&["net", "hotplug_smoke"]),
        Some(ProcNodeSnapshot::File(_))
    );
    if before && removed && !after {
        TestResult::Pass
    } else {
        TestResult::Fail("hotplug unregister did not clear entry")
    }
}
kernel_test_in!("filesystem/procfs/net", smoke_subsystem_can_unregister_file);

/// A driver that brings a device up in its own domain registers the device's
/// table there; whoever opens the file reads it, and drops it last.
fn smoke_device_table_of_a_driver() -> TestResult {
    use super::{lookup_registry, ProcNodeSnapshot};
    use narf_lib::id::DomainId;
    use narf_scheduler::domain_scope::BuiltinDomainScope;
    {
        let _driver = BuiltinDomainScope::enter(DomainId::DRIVER_0);
        register_named_table("net/shared_smoke", "sr0", 0, |name| {
            alloc::format!("table of {name}\n")
        });
    }
    let _reader = BuiltinDomainScope::enter(DomainId::USERSPACE_K);
    let found = lookup_registry(&["net", "shared_smoke"]);
    unregister_named_table("net/shared_smoke");
    match found {
        Some(ProcNodeSnapshot::File(file))
            if narf_memory::is_shared(&*file) && file.read() == b"table of sr0\n" =>
        {
            TestResult::Pass
        }
        _ => TestResult::Fail("the reader has no shared table of the device"),
    }
}
kernel_test_in!("filesystem/procfs/net", smoke_device_table_of_a_driver);
