// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! UDP socket layer — bind / connect / send / recv / options.
//!
//! References (clean-room):
//! - RFC 768 — User Datagram Protocol.
//!   <https://datatracker.ietf.org/doc/html/rfc768>
//! - RFC 6056 §3.2 — Ephemeral port algorithm.
//!   <https://www.rfc-editor.org/rfc/rfc6056>
//! - Linux net/ipv4/udp.c — `__udp4_lib_rcv` dispatch, socket table
//!   lookup, SO_RCVBUF / SO_SNDBUF handling, SO_BROADCAST guard,
//!   IP_PKTINFO / IP_RECVTTL options, SO_REUSEPORT load-balance.
//!   Lines cited inline where logic was verified against the spec.
//!
//! Architecture mirrors `tcp_stack`: a global locked port table maps
//! `dst_port → Vec<Arc<UdpSocket>>` (SO_REUSEPORT allows multiple
//! sockets per port; unconnected sockets accept all sources, connected
//! sockets filter to their peer).
//!
//! The RX path is synchronous: `deliver()` is called from
//! `tcp_stack::handle_udp` with the IP-layer stripped, enqueues the
//! datagram, and returns. There is no async waker — the in-kernel
//! test shim calls `udp_recv` synchronously after injecting a frame.

extern crate alloc;

use alloc::boxed::Box;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU16, AtomicU32, Ordering};
use narf_lib::tcb_arena::TcbVec;
use narf_lib::tcb_map::TcbQueue;

use narf_lib::sync::{lock_with_spare, IrqSafeSpinLock};

use crate::iface;
use crate::local_ports::LocalPorts;
use crate::pkt::{
    ip_checksum, set_ipv4_checksum, write_eth_header, write_ipv4_header, ETHERTYPE_IPV4,
    ETH_HDR_LEN, IPV4_HDR_LEN, IP_PROTO_UDP,
};
use crate::pkt_udp::{UdpHeader, UDP_HDR_LEN};
use crate::udp_rx::{Taken, UdpSum};

/// Largest UDP payload an IPv4 datagram can carry: 65535 - 20 (IPv4 header)
/// - 8 (UDP header). See the EMSGSIZE check in `udp_send_inner`.
pub const UDP_MAX_PAYLOAD: usize = 65507;

// ── Socket options ─────────────────────────────────────────────────

/// Subset of socket options relevant to UDP. Modelled on Linux
/// `udp_setsockopt` (net/ipv4/udp.c:2534+) and `sock_setsockopt`.
#[derive(Clone, Debug)]
#[allow(dead_code)]
pub struct UdpOptions {
    /// SO_BROADCAST: allow sends to 255.255.255.255 / subnet bcast.
    pub broadcast: bool,
    /// SO_RCVBUF: max number of datagrams in the RX queue. When the
    /// queue is full the *arriving* datagram is dropped and the queued ones
    /// are kept, as `__udp_enqueue_schedule_skb` (`net/ipv4/udp.c:1527`)
    /// does: `if (rmem > rcvbuf) goto drop;`.
    pub rcvbuf: usize,
    /// SO_SNDBUF: max single datagram payload in bytes.
    pub sndbuf: usize,
    /// IP_PKTINFO: attach source address and interface index to each
    /// received datagram (stored in `UdpDatagram::pktinfo`).
    pub ip_pktinfo: bool,
    /// IP_RECVTTL: attach the IP TTL to each received datagram.
    pub ip_recvttl: bool,
    /// SO_BINDTODEVICE ifindex (0 = unbound to device).
    pub bind_to_device: u32,
    /// SO_REUSEPORT: allow multiple sockets to bind the same port;
    /// incoming datagrams are distributed across them.
    pub reuseport: bool,
    /// IP_TTL: unicast TTL override (0 = use default 64).
    /// Linux `ip_setsockopt` / `do_ip_setsockopt` (net/ipv4/ip_sockglue.c).
    pub ip_ttl: u8,
    /// IP_TOS: DSCP/ECN byte override for outgoing datagrams (0 = default).
    /// Linux `ip_setsockopt` / `do_ip_setsockopt` (net/ipv4/ip_sockglue.c).
    pub ip_tos: u8,
    /// IP_MTU_DISCOVER value (`IP_PMTUDISC_*`): the IPv4 Don't-Fragment bit,
    /// the send size limit and whether an oversized datagram is fragmented —
    /// `__ip_append_data` / `__ip_make_skb` rules, see [`crate::ip_output`].
    /// DO(2) and PROBE(3) always set DF and refuse datagrams over the MTU
    /// (EMSGSIZE); INTERFACE(4) refuses them too but sends without DF;
    /// WANT(1, default) sets DF on datagrams that fit and fragments larger
    /// ones without it; DONT(0) and OMIT(5) never set DF and fragment. QUIC
    /// sets `IP_PMTUDISC_DO` so its probes are never fragmented.
    pub ip_pmtudisc: i32,
    /// Per-send source-address override from an `IP_PKTINFO` cmsg
    /// (`ipi_spec_dst`). `None` ⇒ use the egress interface's address. QUIC
    /// uses it to pin a reply's source to the address the peer saw.
    pub ip_src_override: Option<[u8; 4]>,
    /// UDP GSO segment size for this send (`UDP_SEGMENT`, the socket default
    /// or a per-`sendmsg` cmsg); 0 sends one datagram. See
    /// [`crate::udp_gso`].
    pub gso_size: u16,
    /// The datagram is a tunnel's and what is inside is left for the device to
    /// cut (`SKB_GSO_UDP_TUNNEL`), which has to be able to: see
    /// `tunnel_egress`.
    pub inner: Option<InnerSegments>,
    /// `sk_no_check_tx` (`SO_NO_CHECK`): transmit with a zero UDP checksum
    /// (`udp_send_skb`'s CHECKSUM_NONE branch). A GSO send refuses it.
    pub no_check_tx: bool,
    /// `sk->sk_priority` (`SO_PRIORITY`, `IP_TOS` via `rt_tos2priority`):
    /// the datagram's `skb->priority` (`ip_setup_cork` → `cork->priority`,
    /// `__ip_make_skb`), copied to every fragment (`ip_copy_metadata`) and
    /// GSO segment.
    pub priority: u32,
    /// The datagram's `SO_TIMESTAMPING` request (`ip_setup_cork` →
    /// `cork->tx_flags`, the key `__ip_append_data` took). Linux puts it on
    /// the datagram's first skb: the first fragment, the first GSO segment.
    pub tstamp: Option<crate::sock_tstamp::TxReq>,
    /// `SCM_TXTIME` launch time as a monotonic Earliest Departure
    /// Time (`skb->tstamp`, `ip_setup_cork` -> `cork->transmit_time`
    /// converted by the socket layer from the `SO_TXTIME` clock);
    /// 0 = send at once. The `fq` qdisc holds the datagram (and
    /// every fragment/GSO segment, `ip_copy_metadata`) until then;
    /// other qdiscs ignore it, as in Linux.
    pub edt_ns: u64,
    /// `sk_mark` (SO_MARK): fwmark policy routing + nft meta mark.
    pub mark: u32,
    /// `sk_uid`: the user of the socket, by which the rules may route.
    pub uid: u32,
    /// SO_DONTROUTE (`SOCK_LOCALROUTE`): only a route without a gateway.
    pub dontroute: bool,
    /// `cork->opt`: the options of the IP header, and the destination in the end:
    /// with a source route the datagram is sent to its first node.
    pub ip_options: Option<(Arc<crate::ip_options::IpOptions>, [u8; 4])>,
}

impl Default for UdpOptions {
    fn default() -> Self {
        Self {
            broadcast: false,
            rcvbuf: 128,
            sndbuf: 65507,
            ip_pktinfo: false,
            ip_recvttl: false,
            bind_to_device: 0,
            reuseport: false,
            ip_ttl: 0, // 0 = that of the route, or else the default
            ip_tos: 0,
            ip_pmtudisc: 1, // IP_PMTUDISC_WANT: DF set (NARF's prior default)
            ip_src_override: None,
            gso_size: 0,
            inner: None,
            no_check_tx: false,
            priority: 0,
            tstamp: None,
            edt_ns: 0,
            mark: 0,
            dontroute: false,
            uid: 0,
            ip_options: None,
        }
    }
}

/// What of the packet inside a tunnel's datagram is left to the device.
#[derive(Clone, Copy, Debug)]
pub struct InnerSegments {
    /// Where its IP header starts in the datagram's payload.
    pub l3: u16,
    /// [`crate::TxMeta::csum_l4`] and [`crate::TxMeta::tso_mss`] of it.
    pub csum: crate::L4CsumKind,
    pub size: u16,
}

// ── Received datagram descriptor ───────────────────────────────────

#[derive(Clone, Debug)]
pub struct UdpDatagram {
    pub src: SocketAddrV4,
    /// Source IP as seen by the IP layer (≡ `src.ip` but kept
    /// separately for IP_PKTINFO).
    pub dst_ip: [u8; 4],
    pub payload: alloc::vec::Vec<u8>,
    pub ttl: u8,
}

/// Minimal IPv4 socket address.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct SocketAddrV4 {
    pub ip: [u8; 4],
    pub port: u16,
}

impl SocketAddrV4 {
    pub const fn new(ip: [u8; 4], port: u16) -> Self {
        Self { ip, port }
    }
    pub const UNSPECIFIED: Self = Self {
        ip: [0, 0, 0, 0],
        port: 0,
    };
}

// ── Error delivery from ICMP ────────────────────────────────────────

/// An ICMP error delivered back to a socket's error queue.
#[derive(Clone, Debug)]
pub struct SockError {
    pub icmp_type: u8,
    pub icmp_code: u8,
    /// Source IP in the ICMP outer header.
    pub from_ip: [u8; 4],
}

impl SockError {
    /// The Linux errno and hard/soft class `udp_err` (net/ipv4/udp.c)
    /// derives from this ICMP error. See [`icmp_err_convert`].
    pub fn linux_errno(&self) -> Option<(i32, bool)> {
        icmp_err_convert(self.icmp_type, self.icmp_code)
    }
}

/// `udp_err`'s mapping of an ICMPv4 error `(type, code)` to `(errno, hard)`:
///
/// - Destination Unreachable code 0..=15 → `icmp_err_convert[code]`
///   (the table in `tcp::core`); higher codes → `EHOSTUNREACH`, soft.
/// - Fragmentation Needed → `EMSGSIZE`, hard (default `IP_PMTUDISC_WANT`).
/// - Parameter Problem → `EPROTO`, hard.
/// - Time Exceeded and any other type → `EHOSTUNREACH`, soft.
/// - Source Quench / Redirect → `None` (never reported to the socket).
///
/// Linux sets `sk_err` only for hard errors on a connected socket unless
/// `IP_RECVERR` is on; callers apply that rule, this only maps.
pub fn icmp_err_convert(icmp_type: u8, icmp_code: u8) -> Option<(i32, bool)> {
    use crate::tcp::core::{ICMP_UNREACH_ERRNO, ICMP_UNREACH_FATAL};
    use narf_lib::errno as e;
    const DEST_UNREACH: u8 = 3;
    const SOURCE_QUENCH: u8 = 4;
    const REDIRECT: u8 = 5;
    const PARAMETERPROB: u8 = 12;
    const FRAG_NEEDED: u8 = 4;
    let (errno, hard) = match icmp_type {
        SOURCE_QUENCH | REDIRECT => return None,
        PARAMETERPROB => (e::EPROTO, true),
        DEST_UNREACH if icmp_code == FRAG_NEEDED => (e::EMSGSIZE, true),
        DEST_UNREACH => match ICMP_UNREACH_ERRNO.get(icmp_code as usize) {
            Some(errno) => (*errno, ICMP_UNREACH_FATAL[icmp_code as usize]),
            None => (e::EHOSTUNREACH, false),
        },
        _ => (e::EHOSTUNREACH, false),
    };
    Some((errno as i32, hard))
}

// ── Cross-layer ICMP error delivery to the userspace socket layer ──

/// A UDP ICMP error handed to the userspace datagram-socket layer for
/// `IP_RECVERR` / `MSG_ERRQUEUE` (QUIC PMTU discovery). `net` cannot reach the
/// userspace socket registry directly, so that layer installs a hook at init
/// and the ICMP input path delivers every UDP error here, in addition to the
/// in-kernel `UdpSocket` err_queue.
#[derive(Clone, Debug)]
pub struct UdpIcmpError {
    pub net_ns_id: u64,
    /// Local (source) address/port of the datagram that triggered the error —
    /// how the userspace layer finds the owning socket.
    pub local_ip: [u8; 4],
    pub local_port: u16,
    /// Remote (destination) address/port of that datagram.
    pub peer_ip: [u8; 4],
    pub peer_port: u16,
    pub icmp_type: u8,
    pub icmp_code: u8,
    /// Mapped Linux errno (`ee_errno`): EMSGSIZE for fragmentation-needed,
    /// ECONNREFUSED for port-unreachable, etc. (see [`icmp_err_convert`]).
    pub errno: u32,
    /// Next-hop MTU for a fragmentation-needed error (`ee_info`), else 0.
    pub info: u32,
    /// The router/host that sent the ICMP error (`sock_extended_err` offender).
    pub offender_ip: [u8; 4],
    /// As much of the datagram's payload as the error quotes, which
    /// `recvmsg(MSG_ERRQUEUE)` returns.
    pub payload: Vec<u8>,
    /// How the error arrived.
    pub rx: crate::icmp_err::ErrorRx<[u8; 4]>,
}

/// Returns whether a socket of a program has sent the datagram.
type UdpIcmpHook = fn(&UdpIcmpError) -> bool;
static UDP_ICMP_HOOK: IrqSafeSpinLock<Option<UdpIcmpHook>> = IrqSafeSpinLock::new(None);

/// Install the userspace datagram-socket ICMP-error sink. Called once at init.
pub fn install_udp_icmp_hook(hook: UdpIcmpHook) {
    *UDP_ICMP_HOOK.lock() = Some(hook);
}

/// Deliver a UDP ICMP error to the userspace socket layer if a hook is
/// installed. The fn pointer is copied out before the call so a re-entrant
/// hook never runs under the registration lock.
/// Returns whether a socket there has sent the datagram.
pub fn notify_udp_icmp_error(err: &UdpIcmpError) -> bool {
    let hook = *UDP_ICMP_HOOK.lock();
    hook.is_some_and(|hook| hook(err))
}

/// Whether a UDP socket of the kernel can have sent a datagram from `ip` and `port`.
pub(crate) fn has_sender(net_ns_id: u64, ip: [u8; 4], port: u16) -> bool {
    let sockets = PORTS[port_shard(port)].entries.lock();
    sockets.iter().any(|(p, s)| {
        *p == port && s.net_ns_id == net_ns_id && (s.local.ip == ip || s.local.ip == [0; 4])
    })
}

// ── UDP socket ─────────────────────────────────────────────────────

#[derive(Debug)]
pub struct UdpSocket {
    pub net_ns_id: u64,
    pub local: SocketAddrV4,
    /// `Some` = connected mode; RX filters to this peer.
    pub peer: IrqSafeSpinLock<Option<SocketAddrV4>>,
    pub rx_queue: IrqSafeSpinLock<TcbQueue<UdpDatagram>>,
    /// ICMP error queue (SO_ERROR).
    pub err_queue: IrqSafeSpinLock<TcbQueue<SockError>>,
    pub options: IrqSafeSpinLock<UdpOptions>,
    /// `inet->inet_id`: the IP ID counter a connected socket's datagrams
    /// take (`ip_select_ident_segs`), seeded randomly by `udp_connect`.
    pub inet_id: AtomicU16,
    /// `sk->sk_rxhash`: the hash of the last datagram a connected socket
    /// queued, which `recvmsg` records for RFS.
    pub sk_rxhash: AtomicU32,
}

impl UdpSocket {
    fn new(net_ns_id: u64, local: SocketAddrV4, options: UdpOptions) -> Self {
        Self {
            net_ns_id,
            local,
            peer: IrqSafeSpinLock::new(None),
            rx_queue: IrqSafeSpinLock::new(TcbQueue::new()),
            err_queue: IrqSafeSpinLock::new(TcbQueue::new()),
            options: IrqSafeSpinLock::new(options),
            inet_id: AtomicU16::new(0),
            sk_rxhash: AtomicU32::new(0),
        }
    }
}

/// `sock_rps_save_rxhash(sk, skb)` for `hash`: `__udp_queue_rcv_skb` saves
/// it for a connected socket (`inet->inet_daddr` set) only.
pub fn sock_rps_save_rxhash(slot: &AtomicU32, hash: u32) {
    if slot.load(Ordering::Relaxed) != hash {
        slot.store(hash, Ordering::Relaxed);
    }
}

// ── Global port table ──────────────────────────────────────────────
//
// Maps dst_port → list of Arc<UdpSocket>.  SO_REUSEPORT populates
// multiple entries for the same port (Linux udp.c:__udp4_lib_mcast_rcv
// and udp_lib_get_port do the same).  The round-robin counter below
// distributes datagrams across them.

// The port table is consulted on EVERY received UDP datagram (`deliver_in`
// filters by `dst_port`), so a single global lock + O(n) scan serialized all
// UDP RX across CPUs. Shard the `(port, socket)` entries 64-way by port: a
// datagram only touches its port's shard, so unrelated ports don't contend and
// each scan shrinks to that shard. The ephemeral-port cursor is a small
// separate lock (the alloc path is cold). `rr_counter` was already the separate
// `RR_COUNTER` atomic.
const PORT_SHARDS: usize = 64;

#[repr(align(64))]
struct PortShard {
    entries: IrqSafeSpinLock<Vec<(u16, Arc<UdpSocket>)>>,
}

impl PortShard {
    const fn new() -> Self {
        Self {
            entries: IrqSafeSpinLock::new(Vec::new()),
        }
    }
}

static PORTS: [PortShard; PORT_SHARDS] = [const { PortShard::new() }; PORT_SHARDS];

#[inline]
fn port_shard(port: u16) -> usize {
    (port as usize) & (PORT_SHARDS - 1)
}

/// True if `(port, net_ns_id)` is already bound.
fn port_taken(port: u16, net_ns_id: u64) -> bool {
    PORTS[port_shard(port)]
        .entries
        .lock()
        .iter()
        .any(|(p, socket)| *p == port && socket.net_ns_id == net_ns_id)
}

/// Allocate a free port of `net_ns_id`'s `ip_local_port_range`
/// (`udp_lib_get_port`).
fn alloc_ephemeral(net_ns_id: u64) -> Option<u16> {
    LocalPorts::of(net_ns_id, 0).udp_port(|port| port_taken(port, net_ns_id))
}

// ── Public API ─────────────────────────────────────────────────────

/// Error type returned from UDP socket operations.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum UdpError {
    /// Tried to bind a port already in use (and SO_REUSEPORT not set).
    AddrInUse,
    /// No ephemeral port was available.
    NoEphemeral,
    /// No interface registered.
    NoInterface,
    /// Broadcast attempted without SO_BROADCAST.
    NoBroadcastPermission,
    /// Socket handle invalid.
    InvalidSocket,
    /// Send buffer too small for this payload.
    MsgTooLong,
    /// `__ip_append_data`'s -EMSGSIZE: the datagram exceeds what the socket's
    /// IP_MTU_DISCOVER mode may send (the MTU for DO / PROBE / INTERFACE,
    /// `IP_MAX_MTU` otherwise). `info` is the `ee_info` Linux's
    /// `ip_local_error` queues for an IP_RECVERR socket: the path MTU.
    LocalMsgSize { info: u32 },
    /// No data in the receive queue.
    WouldBlock,
    /// ICMP error was signalled (see `udp_err_peek`).
    IcmpError,
    /// ARP resolution for the destination failed.
    NetworkUnreachable,
    /// `udp_send_skb`'s -EINVAL for a GSO send: more than
    /// `UDP_MAX_SEGMENTS` segments, or `SO_NO_CHECK` set.
    GsoInvalid,
    /// A netfilter rule dropped the datagram on its way out (-EPERM).
    NotPermitted,
    /// The device has no room for the datagram (-ENOBUFS), which only a socket with
    /// IP_RECVERR hears of.
    DeviceFailure,
    /// There is no memory for the datagram (-ENOBUFS).
    NoMemory,
}

/// Whether the netfilter hooks let a UDP datagram from this host to itself
/// through, which the socket layer hands over without sending a packet on
/// `lo`: out of `lo`, and back in. `Err` when it does not get out.
#[allow(clippy::too_many_arguments)]
pub fn udp_passes_loopback(
    net_ns_id: u64,
    source: [u8; 4],
    destination: [u8; 4],
    source_port: u16,
    destination_port: u16,
    ttl: u8,
    tos: u8,
    payload: &[u8],
) -> Result<bool, UdpError> {
    let ports = (source_port, destination_port);
    let lo = iface::LOOPBACK_IFINDEX;
    let passed = udp_hooks_pass(
        net_ns_id,
        lo,
        (source, destination),
        ports,
        (ttl, tos),
        payload,
    );
    let len = IPV4_HDR_LEN + UDP_HDR_LEN + payload.len();
    let got = match &passed {
        Ok(received) => Some(*received),
        Err(UdpError::NotPermitted) => {
            // `ip_send_skb`.
            crate::ip_mib::count(net_ns_id, crate::ip_mib::Ip::OutDiscards);
            None
        }
        Err(_) => return passed,
    };
    crate::ip_mib::within_host(net_ns_id, destination, (1, len), tos, got);
    passed
}

/// [`udp_passes_loopback`] through the device `ifindex`: the copy of a
/// datagram to a group, or to all, that comes back to this host
/// (`ip_mc_output`, `dev_loopback_xmit`).
#[allow(clippy::too_many_arguments)]
pub fn udp_copy_passes(
    net_ns_id: u64,
    ifindex: u32,
    source: [u8; 4],
    destination: [u8; 4],
    source_port: u16,
    destination_port: u16,
    ttl: u8,
    tos: u8,
    payload: &[u8],
) -> Result<bool, UdpError> {
    let ends = (source, destination);
    let ports = (source_port, destination_port);
    let passed = udp_hooks_pass(net_ns_id, ifindex, ends, ports, (ttl, tos), payload);
    if let Ok(received) = passed {
        let len = IPV4_HDR_LEN + UDP_HDR_LEN + payload.len();
        crate::ip_mib::copy_of_own(net_ns_id, destination, len, tos, received);
    }
    passed
}

/// The hooks for a datagram that this host sends to itself: out of the device `ifindex`, and
/// back in.
fn udp_hooks_pass(
    net_ns_id: u64,
    ifindex: u32,
    (source, destination): ([u8; 4], [u8; 4]),
    (source_port, destination_port): (u16, u16),
    (ttl, tos): (u8, u8),
    payload: &[u8],
) -> Result<bool, UdpError> {
    use crate::netfilter::{ipv4_passes, HOOKS_IN, HOOKS_OUT};

    if !crate::netfilter::filter::meets_ipv4(net_ns_id) {
        return Ok(true);
    }
    let device = iface::name_of_in(net_ns_id, ifindex);
    let udp_len = UDP_HDR_LEN + payload.len();
    let Ok(total) = u16::try_from(IPV4_HDR_LEN + udp_len) else {
        return Err(UdpError::MsgTooLong);
    };
    let mut packet = alloc::vec![0u8; IPV4_HDR_LEN];
    write_ipv4_header(&mut packet, total, IP_PROTO_UDP, source, destination);
    packet[1] = tos;
    packet[8] = ttl;
    set_ipv4_checksum(&mut packet);
    packet.extend_from_slice(&source_port.to_be_bytes());
    packet.extend_from_slice(&destination_port.to_be_bytes());
    packet.extend_from_slice(&(udp_len as u16).to_be_bytes());
    // As lo leaves it: no checksum yet (CHECKSUM_PARTIAL).
    packet.extend_from_slice(&[0, 0]);
    packet.extend_from_slice(payload);
    if !ipv4_passes(net_ns_id, &HOOKS_OUT, "", &device, &packet) {
        return Err(UdpError::NotPermitted);
    }
    Ok(ipv4_passes(net_ns_id, &HOOKS_IN, &device, "", &packet))
}

/// Hand one frame of a datagram — the whole of it, a fragment, or a GSO
/// segment — to `neigh_output`: it waits on `neighbor`'s own queue until ARP
/// answers, and the send succeeds meanwhile (`neigh_resolve_output`). `frame`
/// is complete but for its destination MAC. When resolution gives up the
/// sender hears of it as of an ICMP error ([`link_failure`]); a frame dropped
/// from a full queue is not reported.
fn queue_udp4(
    net_ns_id: u64,
    iface: &iface::NetIfaceSnapshot,
    neighbor: crate::route::Gateway,
    mut frame: Vec<u8>,
    meta: crate::TxMeta,
    info: iface::TxSkbInfo,
    tstamp: Option<crate::sock_tstamp::TxReq>,
) {
    let device = iface.name.clone();
    let len = frame.len();
    let source = crate::pkt::source_of(&frame);
    let send: crate::arp_cache::NeighCont = Box::new(move |mac| {
        let Some(mac) = mac else {
            link_failure(net_ns_id, &frame[ETH_HDR_LEN..]);
            return;
        };
        let Some(iface) = iface::lookup_in(net_ns_id, &device) else {
            return;
        };
        frame[..6].copy_from_slice(&mac);
        let _ = crate::sock_tstamp::xmit_tstamped(&iface, &frame, meta, info, tstamp.as_ref());
    });
    crate::tcp_stack::neigh_output_for(net_ns_id, &iface.name, neighbor, source, (len, send));
}

/// `arp_error_report` → `ipv4_link_failure`: this host tells itself that the
/// destination of the datagram `packet` is an unreachable host (`icmp_send`).
#[inline(never)]
fn link_failure(net_ns_id: u64, packet: &[u8]) {
    /// RFC 1812 §4.3.2.3: the error is 576 bytes at most.
    const MAX_QUOTED: usize = 576 - IPV4_HDR_LEN - 8;
    let ihl = packet.first().map_or(0, |b| usize::from(b & 0x0f) * 4);
    if ihl < IPV4_HDR_LEN || packet.len() < ihl + UDP_HDR_LEN {
        return;
    }
    let quoted = &packet[..packet.len().min(MAX_QUOTED)];
    // Only a first fragment has the ports.
    if u16::from_be_bytes([quoted[6], quoted[7]]) & 0x1fff != 0 {
        return;
    }
    const DEST_UNREACH: u8 = 3;
    const HOST_UNREACH: u8 = 1;
    let mut icmp = alloc::vec![DEST_UNREACH, HOST_UNREACH, 0, 0, 0, 0, 0, 0];
    icmp.extend_from_slice(quoted);
    let this_host = [quoted[12], quoted[13], quoted[14], quoted[15]];
    // Through `lo`, with the precedence of an error (`IPTOS_PREC_INTERNETCONTROL`).
    let ttl = crate::ip_sysctl::default_ttl(net_ns_id);
    let rx = crate::icmp_err::ErrorRx::now(this_host, 1, ttl, quoted[1] & 0x1e | 0xc0);
    let error = (DEST_UNREACH, HOST_UNREACH);
    crate::icmp_sock::deliver_error_rx(net_ns_id, this_host, error, &icmp, rx);
}

/// Bind a new UDP socket to `local`. If `local.port == 0`, a
/// port of `ip_local_port_range` is allocated. Returns `Arc<UdpSocket>`.
/// Mirrors Linux `udp_lib_get_port` (net/ipv4/udp.c:253+).
pub fn udp_bind(local: SocketAddrV4, options: UdpOptions) -> Result<Arc<UdpSocket>, UdpError> {
    udp_bind_in(0, local, options)
}

pub fn udp_bind_in(
    net_ns_id: u64,
    local: SocketAddrV4,
    options: UdpOptions,
) -> Result<Arc<UdpSocket>, UdpError> {
    let port = if local.port == 0 {
        alloc_ephemeral(net_ns_id).ok_or(UdpError::NoEphemeral)?
    } else {
        // Check for collision unless SO_REUSEPORT is set.
        if !options.reuseport && port_taken(local.port, net_ns_id) {
            return Err(UdpError::AddrInUse);
        }
        local.port
    };
    let bound = SocketAddrV4::new(local.ip, port);
    let sock = Arc::new(UdpSocket::new(net_ns_id, bound, options));
    let shard = &PORTS[port_shard(port)];
    lock_with_spare(|| shard.entries.lock(), 1).push((port, sock.clone()));
    Ok(sock)
}

/// Connect a UDP socket to a peer. After this, `udp_send` uses
/// `peer` as the implicit destination and `udp_recv` only accepts
/// datagrams from `peer`. Mirrors Linux `udp_connect` (udp.c:1807+).
pub fn udp_connect(sock: &Arc<UdpSocket>, peer: SocketAddrV4) {
    // `__ip4_datagram_connect`: `atomic_set(&inet->inet_id, get_random_u16())`.
    sock.inet_id
        .store(crate::ip_output::get_random_u16(), Ordering::Relaxed);
    *sock.peer.lock() = Some(peer);
}

/// Disconnect a connected UDP socket (set peer back to None).
pub fn udp_disconnect(sock: &Arc<UdpSocket>) {
    *sock.peer.lock() = None;
}

/// Set a socket option.
pub fn udp_setsockopt(sock: &Arc<UdpSocket>, opt: UdpSockOpt) {
    let mut opts = sock.options.lock();
    match opt {
        UdpSockOpt::Broadcast(v) => opts.broadcast = v,
        UdpSockOpt::RcvBuf(n) => opts.rcvbuf = n,
        UdpSockOpt::SndBuf(n) => opts.sndbuf = n,
        UdpSockOpt::IpPktInfo(v) => opts.ip_pktinfo = v,
        UdpSockOpt::IpRecvTtl(v) => opts.ip_recvttl = v,
        UdpSockOpt::BindToDevice(idx) => opts.bind_to_device = idx,
        UdpSockOpt::ReusePort(v) => opts.reuseport = v,
        UdpSockOpt::IpTtl(v) => opts.ip_ttl = v,
        UdpSockOpt::IpTos(v) => opts.ip_tos = v,
    }
}

/// Socket option discriminant.
#[derive(Copy, Clone, Debug)]
pub enum UdpSockOpt {
    Broadcast(bool),
    RcvBuf(usize),
    SndBuf(usize),
    IpPktInfo(bool),
    IpRecvTtl(bool),
    BindToDevice(u32),
    ReusePort(bool),
    /// IP_TTL: unicast TTL (0 = kernel default 64).
    IpTtl(u8),
    /// IP_TOS: DSCP/ECN byte.
    IpTos(u8),
}

/// Build and send a UDP datagram.
///
/// If `peer` is `None` and the socket is connected, the stored peer
/// is used.  Broadcast to 255.255.255.255 requires `SO_BROADCAST`.
/// Mirrors Linux `udp_sendmsg` (net/ipv4/udp.c:1087+).
pub fn udp_send(
    sock: &Arc<UdpSocket>,
    payload: &[u8],
    peer: Option<SocketAddrV4>,
) -> Result<usize, UdpError> {
    let connected = *sock.peer.lock();
    let dst = match peer {
        Some(p) => p,
        None => connected.ok_or(UdpError::InvalidSocket)?,
    };
    let opts = sock.options.lock().clone();
    // A connected socket's datagrams take its own `inet_id` sequence
    // (`ip_select_ident_segs` checks `inet_daddr`, not this send's address).
    let inet_id = connected.map(|_| &sock.inet_id);
    udp_send_from(
        sock.net_ns_id,
        sock.local.port,
        dst,
        payload,
        &opts,
        inet_id,
    )
}

/// Emit one UDP datagram without needing a bound [`UdpSocket`].
///
/// `udp_send` reads only the namespace, the source port and the options off
/// its socket, so the body is factored out here for callers that HAVE a
/// source port but no socket in this table — notably the userspace socket
/// layer, which keeps its own bookkeeping and must not take a second
/// binding for the same port (that would be EADDRINUSE against itself).
///
/// `inet_id` is the sending socket's `inet_id` counter when that socket is
/// connected, `None` when it is not; it selects how the IP ID is chosen
/// (see [`crate::ip_output::select_ident`]).
pub fn udp_send_from(
    net_ns_id: u64,
    src_port: u16,
    dst: SocketAddrV4,
    payload: &[u8],
    options: &UdpOptions,
    inet_id: Option<&AtomicU16>,
) -> Result<usize, UdpError> {
    udp_send_inner(net_ns_id, src_port, dst, payload, options, inet_id)
}

/// `ip_eth_mc_map` (`include/net/ip.h`): 01:00:5e followed by the low 23
/// bits of the IPv4 group address.
pub fn ip_eth_mc_map(group: [u8; 4]) -> [u8; 6] {
    [0x01, 0x00, 0x5e, group[1] & 0x7f, group[2], group[3]]
}

/// The device, next hop and source address for a datagram to `dst`, or the errno of there
/// being none.
fn egress(
    net_ns_id: u64,
    src_port: u16,
    dst: SocketAddrV4,
    options: &UdpOptions,
) -> Result<iface::Ipv4Egress, i32> {
    iface::ethernet_route_for(
        crate::route::Flow4 {
            onlink: options.dontroute,
            ..crate::route::Flow4::sent(
                net_ns_id,
                dst.ip,
                &crate::route::SocketFlow {
                    by: crate::route::RouteBy {
                        mark: options.mark,
                        uid: options.uid,
                        tos: options.ip_tos,
                    },
                    src: options.ip_src_override.unwrap_or([0; 4]),
                    proto: IP_PROTO_UDP,
                    sport: src_port,
                    dport: dst.port,
                },
            )
        },
        options.bind_to_device,
    )
}

/// The device by which a tunnel's datagram to `dst` leaves, for the tunnel to
/// see whether it can cut what is inside.
pub(crate) fn tunnel_egress(
    net_ns_id: u64,
    src_port: u16,
    dst: SocketAddrV4,
    options: &UdpOptions,
) -> Option<iface::NetIfaceSnapshot> {
    // IPsec would have to have the datagrams one by one.
    if crate::xfrm::active() {
        return None;
    }
    let found = egress(net_ns_id, src_port, dst, options).ok()?;
    Some(found.dev)
}

fn udp_send_inner(
    net_ns_id: u64,
    src_port: u16,
    dst: SocketAddrV4,
    payload: &[u8],
    options: &UdpOptions,
    inet_id: Option<&AtomicU16>,
) -> Result<usize, UdpError> {
    let optlen = options.ip_options.as_ref().map_or(0, |(opt, _)| opt.len());
    // The largest datagram IPv4 can carry: `__ip_append_data`
    // (`net/ipv4/ip_output.c:992`) refuses `length > IP_MAX_MTU(0xFFFF) -
    // sizeof(iphdr)` with EMSGSIZE, and `length` includes the 8-byte UDP
    // header, so the payload limit is 65535 - 20 - 8 = 65507. Checked before
    // SO_SNDBUF so a raised send buffer can never overflow the 16-bit UDP /
    // IP length fields below.
    if payload.len() > UDP_MAX_PAYLOAD {
        return Err(UdpError::MsgTooLong);
    }

    // SO_BROADCAST guard. `udp_sendmsg` (`net/ipv4/udp.c:1247`) fails with
    // EACCES when the route is `RTCF_BROADCAST` and the socket lacks
    // SOCK_BROADCAST. That flag covers the limited broadcast and a local
    // subnet's directed broadcast — not every address ending in .255.
    let is_broadcast = iface::is_broadcast_in(net_ns_id, dst.ip);
    if is_broadcast && !options.broadcast {
        return Err(UdpError::NoBroadcastPermission);
    }

    let (opts_sndbuf, ip_ttl, ip_tos, ip_pmtudisc) = (
        options.sndbuf,
        options.ip_ttl,
        options.ip_tos,
        options.ip_pmtudisc,
    );
    if payload.len() > opts_sndbuf {
        return Err(UdpError::MsgTooLong);
    }

    // Linux keeps rt->dst.dev and rt_nexthop together through neighbour
    // resolution, even when multiple devices can reach the same gateway.
    let iface::Ipv4Egress {
        dev: iface,
        nexthop,
        src,
        metrics: route,
    } = egress(net_ns_id, src_port, dst, options).map_err(|errno| {
        crate::ip_mib::no_route(net_ns_id, errno);
        UdpError::NoInterface
    })?;
    let src_ip = options.ip_src_override.unwrap_or(src);
    let dst_ip = dst.ip;
    let dst_port = dst.port;

    // `ip_make_skb` → `ip_setup_cork` + `__ip_append_data`, after the route
    // lookup and before any neighbour work: an MTU below 68 is ENETUNREACH,
    // a datagram above what IP_MTU_DISCOVER lets this socket send unfragmented
    // is EMSGSIZE. Linux's `ip_local_error` record is the socket layer's to
    // queue, with the MTU carried here.
    let (mtu, ip_pmtudisc) =
        crate::ip_output::fragsize(net_ns_id, dst.ip, ip_pmtudisc, iface.mtu, &route);
    let udp_len = UDP_HDR_LEN + payload.len();
    // A GSO send is appended against `IP_MAX_MTU`, not the path MTU
    // (`__ip_append_data`: `mtu = cork->gso_size ? IP_MAX_MTU : fragsize`).
    let appended = if options.gso_size != 0 || options.inner.is_some() {
        crate::ip_output::append_check_gso(mtu, udp_len + optlen)
    } else {
        crate::ip_output::append_check(ip_pmtudisc, mtu, udp_len + optlen)
    };
    match appended {
        Ok(()) => {}
        Err(crate::ip_output::AppendError::NetUnreach) => return Err(UdpError::NoInterface),
        Err(crate::ip_output::AppendError::MsgSize { info }) => {
            return Err(UdpError::LocalMsgSize {
                info: info - optlen as u32,
            })
        }
    }
    // `udp_send_skb`: the GSO checks run on the built skb, before
    // `ip_send_skb` reaches the neighbour layer.
    let segment = if options.inner.is_some() {
        true
    } else if options.gso_size != 0 {
        match crate::udp_gso::gso_check(
            IPV4_HDR_LEN + optlen,
            payload.len(),
            options.gso_size,
            mtu,
            options.no_check_tx,
        ) {
            Ok(split) => split,
            Err(crate::udp_gso::GsoError::MsgSize) => return Err(UdpError::MsgTooLong),
            Err(crate::udp_gso::GsoError::Invalid) => return Err(UdpError::GsoInvalid),
        }
    } else {
        false
    };

    // A multicast group's neighbour is NUD_NOARP with the `ip_eth_mc_map`
    // address (`arp_mc_map`): it is never looked up, resolved or waited on.
    let is_multicast = dst_ip[0] & 0xf0 == 0xe0;
    let cached = if is_multicast {
        None
    } else {
        crate::arp_cache::lookup(&iface.name, nexthop)
    };
    // `udp_sendmsg` never waits on neighbour discovery: build the complete
    // frame with a placeholder MAC, queue it below, and let the ARP RX path
    // patch + transmit it (`neigh_output`).
    let pending_neighbor = if is_broadcast || is_multicast {
        None
    } else if let Some(mac) = cached {
        Some(Ok(mac))
    } else {
        Some(Err(nexthop))
    };
    let dst_mac = match pending_neighbor {
        None if is_multicast => ip_eth_mc_map(dst_ip),
        None => [0xFF; 6],
        Some(Ok(mac)) => mac,
        Some(Err(_)) => [0; 6],
    };

    let ip_total = IPV4_HDR_LEN + udp_len;
    let frame_len = ETH_HDR_LEN + ip_total;
    let info = iface::TxSkbInfo {
        priority: options.priority,
        rx_queue: None,
        edt_ns: options.edt_ns,
        ..Default::default()
    };
    // A datagram that leaves as one frame — no GSO segmentation, no
    // fragmentation, no neighbour to wait for — is built straight into a
    // buffer of its queue's zero-copy pool when the device has one, and the
    // driver maps it where it lies (Linux builds the skb, the driver
    // `dma_map_single`s it). Anything else is built in memory.
    let mut pooled = if !segment
        && !matches!(pending_neighbor, Some(Err(_)))
        && ip_total <= mtu as usize
        && options.ip_options.is_none()
        && iface.zero_copy_tx()
    {
        let flow = crate::iface::Ipv4Flow {
            proto: IP_PROTO_UDP,
            src: src_ip,
            dst: dst_ip,
            src_port,
            dst_port,
        };
        iface.tx_acquire_ipv4_proto(frame_len, flow, info)
    } else {
        None
    };
    let mut built = Vec::new();
    let frame: &mut [u8] = match pooled.as_mut() {
        Some(f) => {
            let bytes = f.payload_mut();
            bytes.fill(0);
            bytes
        }
        None => {
            // `__ip_append_data`.
            let room = crate::packet_memory::zeroed(frame_len).ok_or(UdpError::NoMemory);
            let room = room.inspect_err(|_| crate::udp_rx::no_room_to_send(net_ns_id));
            built = crate::ip_mib::sent_or_discarded(net_ns_id, room)?;
            &mut built
        }
    };

    // Ethernet header.
    write_eth_header(frame, dst_mac, iface.mac, ETHERTYPE_IPV4);
    // IPv4 header.
    write_ipv4_header(
        &mut frame[ETH_HDR_LEN..],
        ip_total as u16,
        IP_PROTO_UDP,
        src_ip,
        dst_ip,
    );
    // Apply IP_TOS (byte 1) and IP_TTL (byte 8) overrides if set.
    // Linux ref: `__ip_make_skb` in net/ipv4/ip_output.c applies inet->tos
    // and the socket TTL; `ip_do_fragment` copies them into every fragment.
    if ip_tos != 0 {
        frame[ETH_HDR_LEN + 1] = ip_tos;
    }
    frame[ETH_HDR_LEN + 8] = match ip_ttl {
        0 => route.ttl(net_ns_id),
        ttl => ttl,
    };
    // `__ip_make_skb`: the DF bit from IP_MTU_DISCOVER and the datagram's
    // size, then `ip_select_ident`.
    crate::ip_output::make_header(
        net_ns_id,
        &mut frame[ETH_HDR_LEN..ETH_HDR_LEN + IPV4_HDR_LEN],
        ip_pmtudisc,
        mtu - optlen as u32,
        inet_id,
    );
    set_ipv4_checksum(&mut frame[ETH_HDR_LEN..ETH_HDR_LEN + IPV4_HDR_LEN]);

    // UDP header + payload.
    let udp_off = ETH_HDR_LEN + IPV4_HDR_LEN;
    let udp_hdr = UdpHeader {
        src_port,
        dst_port,
        length: udp_len as u16,
        checksum: 0,
    };
    frame[udp_off..udp_off + UDP_HDR_LEN].copy_from_slice(&udp_hdr.encode());
    frame[udp_off + UDP_HDR_LEN..udp_off + UDP_HDR_LEN + payload.len()].copy_from_slice(payload);

    // Compute UDP checksum over pseudo-header + datagram — the whole
    // datagram, before any fragmentation (`udp_send_skb` checksums the
    // corked skb; fragments carry no transport checksum of their own).
    // `sk_no_check_tx` sends a zero checksum (CHECKSUM_NONE). A segmented
    // GSO payload is checksummed per segment by `udp_gso::segment_v4` or by
    // the device. A device that sums datagrams gets this one unsummed
    // (`udp4_hwcsum`), unless it leaves in fragments or IPsec may take it.
    let unsummed = !segment
        && !options.no_check_tx
        && iface.offloads.tx_udp_checksum
        && ip_total + optlen <= mtu as usize
        && !crate::xfrm::active();
    if !segment && !options.no_check_tx && !unsummed {
        let cs = crate::pkt_tcp::ipv4_pseudo_checksum_proto(
            src_ip,
            dst_ip,
            IP_PROTO_UDP,
            &frame[udp_off..udp_off + udp_len],
        );
        let cs = if cs == 0 { 0xFFFF } else { cs };
        frame[udp_off + 6..udp_off + 8].copy_from_slice(&cs.to_be_bytes());
    }

    if let Some((opt, destination)) = &options.ip_options {
        built = opt.insert(frame, ETH_HDR_LEN, *destination);
    }
    let frame = match pooled.as_mut() {
        Some(f) => f.payload_mut(),
        None => &mut built[..],
    };
    // LOCAL_OUT / POST_ROUTING see the whole datagram; `ip_finish_output`
    // fragments after them.
    let verdict =
        crate::tcp_stack::nf_tx_filter_in(net_ns_id, &iface.name, &mut frame[ETH_HDR_LEN..]);
    if verdict != crate::netfilter::Verdict::Accept {
        if let Some(f) = pooled {
            iface.tx_return(f);
        }
        // `nf_hook_slow`: NF_DROP is -EPERM to the sender.
        return if verdict == crate::netfilter::Verdict::Drop {
            // `ip_send_skb`.
            crate::ip_mib::count(net_ns_id, crate::ip_mib::Ip::OutDiscards);
            Err(UdpError::NotPermitted)
        } else {
            Ok(payload.len())
        };
    }
    // A datagram that the device cuts itself goes to it whole.
    let longest = iface.offloads.max_uso_bytes as usize;
    let whole = options.inner.is_some() || (segment && frame.len() <= longest);
    let mut meta = crate::TxMeta::plain();
    if whole || unsummed {
        meta = crate::TxMeta {
            tso_mss: whole.then_some(options.gso_size),
            ..crate::TxMeta::with_csum(crate::L4CsumKind::Udp)
        };
    }
    if let Some(inner) = options.inner {
        meta = crate::TxMeta {
            csum_l4: Some(inner.csum),
            tso_mss: Some(inner.size),
            tunnel: Some(crate::TxTunnel {
                outer_l4: IPV4_HDR_LEN as u16,
                inner_l3: (IPV4_HDR_LEN + UDP_HDR_LEN) as u16 + inner.l3,
                csum: !options.no_check_tx,
            }),
            ..crate::TxMeta::plain()
        };
    }
    // `udp_set_csum` of a tunnel, too.
    if (whole || unsummed) && !options.no_check_tx {
        // With the addresses that the hooks may have changed, and behind the
        // options of the IP header.
        let udp_off = udp_off + optlen;
        let (mut src, mut dst) = ([0u8; 4], [0u8; 4]);
        src.copy_from_slice(&frame[ETH_HDR_LEN + 12..ETH_HDR_LEN + 16]);
        dst.copy_from_slice(&frame[ETH_HDR_LEN + 16..ETH_HDR_LEN + 20]);
        let seed = crate::pkt_tcp::ipv4_pseudo_seed(src, dst, IP_PROTO_UDP, udp_len as u16);
        frame[udp_off + 6..udp_off + 8].copy_from_slice(&seed.to_be_bytes());
    }
    if let Some(mut f) = pooled {
        if !crate::ip_output::needs_fragment(f.payload(), ETH_HDR_LEN, mtu) {
            if let Some(req) = &options.tstamp {
                crate::sock_tstamp::attach_tstamp(&iface, &mut f, req);
            }
            let sent = iface.xmit_frame_info(f, meta, info);
            return match crate::ip_mib::sent_or_discarded(net_ns_id, sent) {
                Ok(()) => Ok(payload.len()),
                Err(()) => {
                    crate::udp_rx::no_room_to_send(net_ns_id);
                    Err(UdpError::DeviceFailure)
                }
            };
        }
        // A netfilter mangle grew it past the MTU: fragment from memory.
        built = f.payload().to_vec();
        iface.tx_return(f);
    }
    let frame = built;
    let ignore_df = crate::ip_output::ip_sk_ignore_df(ip_pmtudisc);
    // LOCAL_OUT / POST_ROUTING saw the whole GSO datagram; the device path
    // (`validate_xmit_skb` → `__udp_gso_segment`) splits it afterwards.
    let out_frames = if segment && !whole {
        crate::udp_gso::segment_v4(&frame, ETH_HDR_LEN, usize::from(options.gso_size))
    } else {
        alloc::vec![frame]
    };
    if let Some(Err(neighbor)) = pending_neighbor {
        // Every fragment (or GSO segment) goes to `neigh_output` on its own;
        // an unresolved neighbour queues each of them, in order.
        let mut frames = Vec::new();
        for frame in out_frames {
            if !whole && crate::ip_output::needs_fragment(&frame, ETH_HDR_LEN, mtu) {
                crate::ip_output::ip_finish_output(
                    net_ns_id,
                    &frame,
                    ETH_HDR_LEN,
                    mtu,
                    ignore_df,
                    |f| {
                        frames.push(f.to_vec());
                        Ok(())
                    },
                )
                .map_err(|_| {
                    crate::ip_mib::count(net_ns_id, crate::ip_mib::Ip::OutDiscards);
                    UdpError::MsgTooLong
                })?;
            } else {
                frames.push(frame);
            }
        }
        // Resolution runs on the device the frames wait on, so the reply that
        // releases them is the one that can arrive there. The timestamp
        // request rides the datagram's first frame.
        let mut tstamp = options.tstamp.clone();
        for frame in frames {
            queue_udp4(
                net_ns_id,
                &iface,
                neighbor,
                frame,
                meta,
                info,
                tstamp.take(),
            );
        }
        return Ok(payload.len());
    }
    // The timestamp request rides the datagram's first frame.
    let mut tstamp = options.tstamp.as_ref();
    // `ip_finish_output_gso`: the MTU is about the segments, which
    // `udp_gso::gso_check` held against it.
    let mtu = if whole { u32::MAX } else { mtu };
    for frame in &out_frames {
        let sent = crate::ip_output::ip_finish_output(
            net_ns_id,
            frame,
            ETH_HDR_LEN,
            mtu,
            ignore_df,
            |f| crate::sock_tstamp::xmit_tstamped(&iface, f, meta, info, tstamp.take()),
        );
        match crate::ip_mib::sent_or_discarded(net_ns_id, sent) {
            Ok(()) => {}
            Err(crate::ip_output::OutputError::MsgSize) => return Err(UdpError::MsgTooLong),
            Err(crate::ip_output::OutputError::Output) => {
                crate::udp_rx::no_room_to_send(net_ns_id);
                return Err(UdpError::DeviceFailure);
            }
        }
    }
    Ok(payload.len())
}

/// Pop the next received datagram from the socket. Returns
/// `Err(WouldBlock)` if the queue is empty. Mirrors Linux
/// `udp_recvmsg` (net/ipv4/udp.c:1638+).
pub fn udp_recv(sock: &Arc<UdpSocket>, buf: &mut [u8]) -> Result<(usize, SocketAddrV4), UdpError> {
    // `inet_recvmsg` → `sock_rps_record_flow(sk)`: a connected UDP socket is
    // `TCP_ESTABLISHED`.
    if sock.peer.lock().is_some() && crate::rps::rfs_needed() {
        crate::rps::sock_rps_record_flow_hash(sock.sk_rxhash.load(Ordering::Relaxed));
    }
    let dg = {
        let mut q = sock.rx_queue.lock();
        q.pop_front().ok_or(UdpError::WouldBlock)?
    };
    let n = buf.len().min(dg.payload.len());
    buf[..n].copy_from_slice(&dg.payload[..n]);
    Ok((n, dg.src))
}

/// Peek at the next ICMP error without consuming it.
pub fn udp_err_peek(sock: &Arc<UdpSocket>) -> Option<SockError> {
    sock.err_queue.lock().front().cloned()
}

/// Drain the next ICMP error from the error queue.
pub fn udp_err_recv(sock: &Arc<UdpSocket>) -> Option<SockError> {
    sock.err_queue.lock().pop_front()
}

/// Unregister the socket from the port table and free its port.
pub fn udp_close(sock: &Arc<UdpSocket>) {
    let port = sock.local.port;
    PORTS[port_shard(port)]
        .entries
        .lock()
        .retain(|(p, s)| !(*p == port && Arc::ptr_eq(s, sock)));
}

pub(crate) fn remove_namespace(net_ns_id: u64) {
    for shard in &PORTS {
        shard
            .entries
            .lock()
            .retain(|(_, socket)| socket.net_ns_id != net_ns_id);
    }
}

// ── RX dispatch ────────────────────────────────────────────────────
//
// Called from `tcp_stack::handle_udp` with the IPv4 header already
// stripped.  Looks up matching sockets by dst_port; for SO_REUSEPORT
// buckets, round-robins across candidates (Linux udp.c:1844).

static RR_COUNTER: AtomicU32 = AtomicU32::new(0);

/// The IP-header fields a received datagram carries up to its socket: what
/// Linux's receive control messages read from `ip_hdr(skb)` /
/// `ipv6_hdr(skb)`. IPv4: TTL and TOS (`IP_TTL`, `IP_TOS`). IPv6: hop limit
/// and traffic class (`IPV6_HOPLIMIT`, `IPV6_TCLASS`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RxIpMeta {
    /// IPv4 TTL, or IPv6 hop limit.
    pub ttl: u8,
    /// IPv4 TOS byte, or IPv6 traffic class.
    pub tos: u8,
    /// The options of an IPv4 header (IP_RECVOPTS, IP_RETOPTS).
    pub options: crate::ip_options::RxOptions,
    /// What is known of the checksum of the datagram.
    pub sum: crate::udp_rx::UdpSum,
}

/// Deliver a received UDP datagram to matching socket(s).
/// `datagram` is the raw UDP segment (header + payload, 8+ bytes).
pub fn deliver(src_ip: [u8; 4], dst_ip: [u8; 4], datagram: &[u8], meta: RxIpMeta) {
    deliver_in(0, src_ip, dst_ip, datagram, meta, 0);
}

/// `fn(net_ns_id, src_ip, src_port, dst_ip, dst_port, payload, in_ifindex)
/// -> bool` — hand a datagram to the userspace socket layer, which keeps
/// its own port table. Returns whether a socket there consumed it.
///
/// `in_ifindex` is the arrival interface, so that layer can apply the same
/// SO_BINDTODEVICE rule; without it the check would hold for in-kernel
/// sockets and silently not for userspace ones.
///
/// `RxIpMeta` carries the IP header's TTL/hop limit and TOS/traffic class for
/// the socket's receive control messages.
type UserDeliverHook = fn(u64, &[u8], u16, &[u8], u16, &[u8], u32, RxIpMeta) -> bool;

static USER_DELIVER_HOOK: core::sync::atomic::AtomicUsize = core::sync::atomic::AtomicUsize::new(0);

/// Install the userspace-socket delivery hook.
///
/// AF_INET datagram sockets live in the userspace crate with their own
/// bookkeeping, so the RX demux has to ask it rather than the other way
/// round — this crate cannot depend on that one.
pub fn install_user_deliver_hook(hook: UserDeliverHook) {
    USER_DELIVER_HOOK.store(hook as usize, core::sync::atomic::Ordering::Release);
}

/// Clear the userspace-socket delivery hook, so a smoke that installed
/// a stub does not leak it into the next smoke. Test-only.
#[doc(hidden)]
pub fn __reset_user_deliver_hook_for_test() {
    USER_DELIVER_HOOK.store(0, core::sync::atomic::Ordering::Release);
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn user_deliver(
    net_ns_id: u64,
    src_ip: &[u8],
    src_port: u16,
    dst_ip: &[u8],
    dst_port: u16,
    payload: &[u8],
    in_ifindex: u32,
    meta: RxIpMeta,
) -> bool {
    let raw = USER_DELIVER_HOOK.load(core::sync::atomic::Ordering::Acquire);
    if raw == 0 {
        return false;
    }
    // SAFETY: `raw` was stored by `install_user_deliver_hook` from a
    // `UserDeliverHook`, the only writer of this slot, and function
    // pointers are never unmapped.
    let hook: UserDeliverHook = unsafe { core::mem::transmute(raw) };
    hook(
        net_ns_id, src_ip, src_port, dst_ip, dst_port, payload, in_ifindex, meta,
    )
}

/// Demultiplex a received UDP datagram to the sockets bound for it.
///
/// `in_ifindex` is the interface it ARRIVED on — Linux's `dif` — and 0
/// means "unknown", which matches any socket. Without it SO_BINDTODEVICE
/// cannot be honoured on receive: a socket pinned to one NIC would still be
/// handed datagrams that came in on another.
pub fn deliver_in(
    net_ns_id: u64,
    src_ip: [u8; 4],
    dst_ip: [u8; 4],
    datagram: &[u8],
    meta: RxIpMeta,
    in_ifindex: u32,
) {
    let _ = deliver_to(net_ns_id, src_ip, dst_ip, datagram, meta, in_ifindex);
}

/// [`deliver_in`] that tells who took the datagram.
pub(crate) fn deliver_to(
    net_ns_id: u64,
    src_ip: [u8; 4],
    dst_ip: [u8; 4],
    datagram: &[u8],
    mut meta: RxIpMeta,
    in_ifindex: u32,
) -> Taken {
    if datagram.len() < UDP_HDR_LEN {
        return Taken::No;
    }
    let src_port = u16::from_be_bytes([datagram[0], datagram[1]]);
    let dst_port = u16::from_be_bytes([datagram[2], datagram[3]]);
    let udp_len = u16::from_be_bytes([datagram[4], datagram[5]]) as usize;
    // `__udp4_lib_rcv` (`net/ipv4/udp.c:2412-2418`): a length field larger
    // than what arrived, or smaller than the header, is a short packet and is
    // dropped; bytes past the length field (link-layer padding) are trimmed.
    if udp_len > datagram.len() || udp_len < UDP_HDR_LEN {
        return Taken::No;
    }
    let payload = &datagram[UDP_HDR_LEN..udp_len];
    // `udp_queue_rcv_one_skb` → `encap_rcv`: a UDP tunnel socket (a
    // `wireguard` device's) takes the datagram before the socket table, after
    // a look at its checksum.
    let tunnel = || {
        crate::wireguard::device::owns_udp_port(net_ns_id, dst_port)
            || crate::vxlan::owns_udp_port(net_ns_id, dst_port, false)
    };
    if meta.sum != UdpSum::Right && tunnel() && !meta.sum.is_right(payload) {
        return Taken::Wrong;
    }
    if crate::wireguard::device::encap_rcv_v4(
        net_ns_id,
        src_ip,
        dst_ip,
        &datagram[..udp_len],
        in_ifindex,
    ) {
        return Taken::ByTunnel;
    }
    // `vxlan_rcv` drops what is for no network of its devices.
    if crate::vxlan::encap_rcv_v4(net_ns_id, src_ip, dst_ip, &datagram[..udp_len], in_ifindex)
        || crate::vxlan::owns_udp_port(net_ns_id, dst_port, false)
    {
        return Taken::ByTunnel;
    }

    let src_addr = SocketAddrV4::new(src_ip, src_port);

    // Collect candidate sockets for this dst_port.
    // `compute_score` (`net/ipv4/udp.c:398`):
    //
    //     dev_match = udp_sk_bound_dev_eq(net, sk->sk_bound_dev_if, dif, sdif);
    //     if (!dev_match)
    //             return -1;
    //     if (sk->sk_bound_dev_if)
    //             score += 4;
    //
    // Two rules, and both matter. A socket bound to a DIFFERENT interface
    // is not a candidate at all; and among sockets that do match, one bound
    // to this interface OUTRANKS an unbound one — so a wildcard listener
    // does not steal traffic from a socket that asked for this NIC
    // specifically.
    let mut candidates = on_port(net_ns_id, dst_port);
    candidates.retain(|socket| {
        let bound = socket.options.lock().bind_to_device;
        // `inet_bound_dev_eq`: an unbound socket matches anything;
        // a bound one only its own interface. An unknown arrival
        // interface (0) cannot contradict a binding, so it matches.
        bound == 0 || in_ifindex == 0 || bound == in_ifindex
    });
    if candidates.len() > 1 {
        // Device-bound sockets first — the `score += 4` above.
        candidates.sort_by_key(|s| u8::from(s.options.lock().bind_to_device == 0));
        let best_is_bound = candidates[0].options.lock().bind_to_device != 0;
        if best_is_bound {
            candidates.retain(|s| s.options.lock().bind_to_device != 0);
        }
    }

    if candidates.is_empty() {
        // No in-kernel socket owns this port. AF_INET datagram sockets live
        // in the userspace crate with their own port table, so ask it
        // before the datagram is dropped — that table is the only place a
        // userspace `bind()` is recorded.
        let claimed = user_deliver(
            net_ns_id, &src_ip, src_port, &dst_ip, dst_port, payload, in_ifindex, meta,
        );
        return if claimed { Taken::Yes } else { Taken::No };
    }
    // What is read in the kernel is looked at as it arrives.
    if !meta.sum.is_right(payload) {
        return Taken::Wrong;
    }

    // SO_REUSEPORT: pick one by round-robin (Linux udp.c:1844).
    // For single-socket case this is just candidates[0].
    let idx = (RR_COUNTER.fetch_add(1, Ordering::Relaxed) as usize) % candidates.len();
    let sock = &candidates[idx];

    // Connected-mode filter: drop if peer doesn't match.
    let peer_opt = *sock.peer.lock();
    if let Some(peer) = peer_opt {
        if peer.ip != src_ip || peer.port != src_port {
            return Taken::Yes;
        }
        // `__udp_queue_rcv_skb`: `if (inet_sk(sk)->inet_daddr)
        // sock_rps_save_rxhash(sk, skb)`.
        sock_rps_save_rxhash(&sock.sk_rxhash, crate::rps::current_rx_hash());
    }

    let opts = sock.options.lock().clone();
    let dg = UdpDatagram {
        src: src_addr,
        dst_ip,
        payload: payload.to_vec(),
        ttl: meta.ttl,
    };

    // A full queue drops the ARRIVING datagram and keeps what is already
    // queued: `__udp_enqueue_schedule_skb` (`net/ipv4/udp.c:1527`) checks
    // `if (rmem > rcvbuf) goto drop;` before charging the new skb.
    let mut q = sock.rx_queue.lock();
    if q.len() < opts.rcvbuf {
        narf_memory::debug_assert_shared(dg.payload.as_slice());
        q.push_back(dg);
    }
    Taken::Yes
}

/// The sockets of namespace `net_ns_id` that have `port`, in the order they were
/// bound. Any number can share one with SO_REUSEPORT.
fn on_port(net_ns_id: u64, port: u16) -> Vec<Arc<UdpSocket>> {
    let has_it = |(p, s): &&(u16, Arc<UdpSocket>)| *p == port && s.net_ns_id == net_ns_id;
    narf_lib::sync::snapshot_pre_reserved(
        || PORTS[port_shard(port)].entries.lock(),
        |entries| entries.iter().filter(has_it).count(),
        |entries, found| {
            let on_port = entries.iter().filter(has_it);
            found.extend(on_port.map(|(_, s)| s.clone()));
        },
    )
}

/// Snapshot of one UDP socket's fields-of-interest, used to
/// render `/proc/net/udp`. Mirrors what Linux's `udp4_seq_show`
/// extracts per row.
#[derive(Clone, Debug)]
pub struct UdpSocketSnapshot {
    pub local_addr: [u8; 4],
    pub local_port: u16,
    pub remote_addr: [u8; 4],
    pub remote_port: u16,
    /// Linux convention: 7=CLOSE (unconnected UDP), 1=ESTABLISHED
    /// (connected UDP, peer set).
    pub state_code: u8,
    pub tx_queue: u32,
    pub rx_queue: u32,
}

/// Snapshot every bound UDP socket. Cheap: a few fields per entry.
pub fn snapshot() -> alloc::vec::Vec<UdpSocketSnapshot> {
    snapshot_in(0)
}

pub fn snapshot_in(net_ns_id: u64) -> alloc::vec::Vec<UdpSocketSnapshot> {
    let mut out = Vec::new();
    let mut place = SocketPlace::default();
    while let Some(sockets) = sockets_from(net_ns_id, place) {
        for (at, socket) in sockets {
            place = at;
            out.extend(socket);
        }
    }
    out
}

/// A place in the table of bound sockets, for a listing that is made in pieces:
/// behind the socket at the address `last`, which had the number `index` in
/// `shard`. The default is before the first.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SocketPlace {
    shard: usize,
    index: usize,
    last: usize,
}

/// The next few sockets behind `place`, each with the place behind it, and `None`
/// when there are no more. One of another namespace is there without what it is.
pub fn sockets_from(
    net_ns_id: u64,
    place: SocketPlace,
) -> Option<Vec<(SocketPlace, Option<UdpSocketSnapshot>)>> {
    /// So many are taken with the lock over the shard held.
    const TAKEN: usize = 32;
    let mut from = place;
    let taken = loop {
        let entries = PORTS.get(from.shard)?.entries.lock();
        let first = match from.last {
            0 => 0,
            last => crate::netlink_dump::behind(entries.iter(), from.index, |(_, socket)| {
                Arc::as_ptr(socket).addr() == last
            }),
        };
        let behind = entries.iter().enumerate().skip(first).take(TAKEN);
        let taken: Vec<_> = behind
            .map(|(index, (_, socket))| (index, socket.clone()))
            .collect();
        if !taken.is_empty() {
            break taken;
        }
        from = SocketPlace {
            shard: from.shard + 1,
            ..SocketPlace::default()
        };
    };
    let of = |(index, socket): (usize, Arc<UdpSocket>)| {
        let at = SocketPlace {
            shard: from.shard,
            index,
            last: Arc::as_ptr(&socket).addr(),
        };
        (
            at,
            (socket.net_ns_id == net_ns_id).then(|| snapshot_of(&socket)),
        )
    };
    Some(taken.into_iter().map(of).collect())
}

fn snapshot_of(socket: &UdpSocket) -> UdpSocketSnapshot {
    let peer = *socket.peer.lock();
    let (remote_addr, remote_port, state_code) = match peer {
        Some(peer) => (peer.ip, peer.port, 0x01),
        None => ([0u8; 4], 0u16, 0x07),
    };
    let rx_queue = socket.rx_queue.lock().len() as u32;
    UdpSocketSnapshot {
        local_addr: socket.local.ip,
        local_port: socket.local.port,
        remote_addr,
        remote_port,
        state_code,
        tx_queue: 0, // UDP has no kernel send queue (sync send)
        rx_queue,
    }
}

/// Deliver an ICMP error to the socket whose local addr / port
/// matches the embedded original-datagram header.
/// Called from `icmp_sock::deliver_error`.
pub fn deliver_icmp_error(orig_src_ip: [u8; 4], orig_src_port: u16, err: SockError) {
    deliver_icmp_error_in(0, orig_src_ip, orig_src_port, err);
}

pub fn deliver_icmp_error_in(
    net_ns_id: u64,
    orig_src_ip: [u8; 4],
    orig_src_port: u16,
    err: SockError,
) -> bool {
    // `__udp4_lib_lookup` matches a wildcard (INADDR_ANY) bind as
    // well as an exact one; requiring an exact local address meant a
    // socket bound to 0.0.0.0 never saw its ICMP errors (so never
    // learned ECONNREFUSED).
    let candidates = on_port(net_ns_id, orig_src_port)
        .into_iter()
        .filter(|s| s.local.ip == orig_src_ip || s.local.ip == [0, 0, 0, 0]);
    let mut accepts_pmtu = false;
    for sock in candidates {
        sock.err_queue.lock().push_back(err.clone());
        accepts_pmtu |= crate::ip_output::ip_sk_accept_pmtu(sock.options.lock().ip_pmtudisc);
    }
    accepts_pmtu
}

// ── Tests ──────────────────────────────────────────────────────────

use narf_kernel_test::{kernel_test_in, TestResult};

fn smoke_udp_bind_ephemeral_port_range() -> TestResult {
    let sock = match udp_bind(SocketAddrV4::UNSPECIFIED, UdpOptions::default()) {
        Ok(s) => s,
        Err(_) => return TestResult::Fail("bind ephemeral failed"),
    };
    let p = sock.local.port;
    udp_close(&sock);
    let (low, high) = crate::local_ports::range(0);
    if !(low..=high).contains(&p) {
        return TestResult::Fail("port outside ip_local_port_range");
    }
    TestResult::Pass
}
kernel_test_in!("net/udp", smoke_udp_bind_ephemeral_port_range);

fn smoke_udp_bind_collision_returns_addr_in_use() -> TestResult {
    let port = 59001u16;
    let addr = SocketAddrV4::new([127, 0, 0, 1], port);
    let s1 = match udp_bind(addr, UdpOptions::default()) {
        Ok(s) => s,
        Err(_) => return TestResult::Fail("first bind failed"),
    };
    let result = udp_bind(addr, UdpOptions::default());
    udp_close(&s1);
    match result {
        Err(UdpError::AddrInUse) => TestResult::Pass,
        _ => TestResult::Fail("expected AddrInUse on duplicate bind"),
    }
}
kernel_test_in!("net/udp", smoke_udp_bind_collision_returns_addr_in_use);

fn smoke_udp_reuseport_two_sockets_same_port() -> TestResult {
    let port = 59002u16;
    let addr = SocketAddrV4::new([127, 0, 0, 1], port);
    let opts = UdpOptions {
        reuseport: true,
        ..Default::default()
    };
    let s1 = match udp_bind(addr, opts.clone()) {
        Ok(s) => s,
        Err(_) => return TestResult::Fail("s1 bind failed"),
    };
    let s2 = match udp_bind(addr, opts) {
        Ok(s) => s,
        Err(_) => {
            udp_close(&s1);
            return TestResult::Fail("s2 bind failed — SO_REUSEPORT should allow it");
        }
    };
    udp_close(&s1);
    udp_close(&s2);
    TestResult::Pass
}
kernel_test_in!("net/udp", smoke_udp_reuseport_two_sockets_same_port);

fn smoke_udp_recv_loopback_inject() -> TestResult {
    let port = 59010u16;
    let sock = match udp_bind(SocketAddrV4::new([0, 0, 0, 0], port), UdpOptions::default()) {
        Ok(s) => s,
        Err(_) => return TestResult::Fail("bind failed"),
    };
    let payload = b"hello-udp";
    // Simulate the RX path: build a raw UDP segment and call deliver.
    let mut seg = [0u8; 8 + 9]; // UDP header + "hello-udp"
    seg[0..2].copy_from_slice(&9001u16.to_be_bytes()); // src port
    seg[2..4].copy_from_slice(&port.to_be_bytes()); // dst port
    seg[4..6].copy_from_slice(&(17u16).to_be_bytes()); // length=17
    seg[6..8].copy_from_slice(&[0, 0]); // checksum disabled
    seg[8..17].copy_from_slice(payload);

    deliver(
        [10, 0, 0, 1],
        [0, 0, 0, 0],
        &seg,
        RxIpMeta {
            ttl: 64,
            tos: 0,
            options: Default::default(),
            sum: Default::default(),
        },
    );

    let mut buf = [0u8; 64];
    let result = udp_recv(&sock, &mut buf);
    udp_close(&sock);
    match result {
        Ok((n, src)) => {
            if &buf[..n] != payload {
                return TestResult::Fail("payload mismatch");
            }
            if src.port != 9001 {
                return TestResult::Fail("src port mismatch");
            }
            TestResult::Pass
        }
        Err(_) => TestResult::Fail("recv returned error after deliver"),
    }
}
kernel_test_in!("net/udp", smoke_udp_recv_loopback_inject);

fn smoke_udp_connected_mode_filters_peer() -> TestResult {
    let port = 59011u16;
    let sock = match udp_bind(SocketAddrV4::new([0, 0, 0, 0], port), UdpOptions::default()) {
        Ok(s) => s,
        Err(_) => return TestResult::Fail("bind failed"),
    };
    // Connect to 10.0.0.2:9002 — traffic from 10.0.0.99:9003 must be dropped.
    udp_connect(&sock, SocketAddrV4::new([10, 0, 0, 2], 9002));

    let mut seg = [0u8; 8 + 4];
    seg[0..2].copy_from_slice(&9003u16.to_be_bytes()); // wrong src port
    seg[2..4].copy_from_slice(&port.to_be_bytes());
    seg[4..6].copy_from_slice(&(12u16).to_be_bytes());
    seg[8..12].copy_from_slice(b"drop");
    deliver(
        [10, 0, 0, 99],
        [0, 0, 0, 0],
        &seg,
        RxIpMeta {
            ttl: 64,
            tos: 0,
            options: Default::default(),
            sum: Default::default(),
        },
    );

    let mut buf = [0u8; 64];
    let result = udp_recv(&sock, &mut buf);
    udp_close(&sock);
    match result {
        Err(UdpError::WouldBlock) => TestResult::Pass,
        _ => TestResult::Fail("connected-mode filter failed: wrong-peer packet accepted"),
    }
}
kernel_test_in!("net/udp", smoke_udp_connected_mode_filters_peer);

fn smoke_udp_broadcast_guard() -> TestResult {
    // Without SO_BROADCAST, sending to 255.255.255.255 must fail.
    let port = 59012u16;
    let sock = match udp_bind(SocketAddrV4::new([0, 0, 0, 0], port), UdpOptions::default()) {
        Ok(s) => s,
        Err(_) => return TestResult::Fail("bind failed"),
    };
    let peer = SocketAddrV4::new([255, 255, 255, 255], 9999);
    let result = udp_send(&sock, b"broadcast", Some(peer));
    udp_close(&sock);
    match result {
        Err(UdpError::NoBroadcastPermission) => TestResult::Pass,
        _ => TestResult::Fail("expected NoBroadcastPermission without SO_BROADCAST"),
    }
}
kernel_test_in!("net/udp", smoke_udp_broadcast_guard);

/// A full queue drops the ARRIVING datagram and keeps the queued ones:
/// `__udp_enqueue_schedule_skb` (`net/ipv4/udp.c:1527`) is
/// `if (rmem > rcvbuf) goto drop;` before charging the new skb.
fn smoke_udp_rcvbuf_full_drops_newest() -> TestResult {
    let port = 59013u16;
    let opts = UdpOptions {
        rcvbuf: 2, // keep only 2 datagrams
        ..Default::default()
    };
    let sock = match udp_bind(SocketAddrV4::new([0, 0, 0, 0], port), opts) {
        Ok(s) => s,
        Err(_) => return TestResult::Fail("bind failed"),
    };
    // Inject 3 datagrams: A, B, C. C arrives at a full queue and is dropped.
    for b in [b'A', b'B', b'C'] {
        deliver(
            [10, 0, 0, 1],
            [0, 0, 0, 0],
            &seg(9001, port, &[b]),
            RxIpMeta {
                ttl: 64,
                tos: 0,
                options: Default::default(),
                sum: Default::default(),
            },
        );
    }
    let mut got = alloc::vec::Vec::new();
    let mut buf = [0u8; 8];
    while let Ok((1, _)) = udp_recv(&sock, &mut buf) {
        got.push(buf[0]);
    }
    udp_close(&sock);
    if got != [b'A', b'B'] {
        return TestResult::Fail("full queue must keep A,B and drop the arriving C");
    }
    TestResult::Pass
}
kernel_test_in!("net/udp", smoke_udp_rcvbuf_full_drops_newest);

fn smoke_udp_large_datagram_under_mtu() -> TestResult {
    // 1400-byte payload: within typical 1500-byte MTU. Deliver and recv.
    let port = 59014u16;
    let sock = match udp_bind(SocketAddrV4::new([0, 0, 0, 0], port), UdpOptions::default()) {
        Ok(s) => s,
        Err(_) => return TestResult::Fail("bind failed"),
    };
    let big_payload = alloc::vec![0xABu8; 1400];
    let mut seg = alloc::vec![0u8; UDP_HDR_LEN + 1400];
    seg[0..2].copy_from_slice(&9001u16.to_be_bytes());
    seg[2..4].copy_from_slice(&port.to_be_bytes());
    seg[4..6].copy_from_slice(&((UDP_HDR_LEN + 1400) as u16).to_be_bytes());
    seg[UDP_HDR_LEN..].copy_from_slice(&big_payload);

    deliver(
        [10, 0, 0, 1],
        [0, 0, 0, 0],
        &seg,
        RxIpMeta {
            ttl: 64,
            tos: 0,
            options: Default::default(),
            sum: Default::default(),
        },
    );

    let mut buf = alloc::vec![0u8; 1500];
    let result = udp_recv(&sock, &mut buf);
    udp_close(&sock);
    match result {
        Ok((1400, _)) => TestResult::Pass,
        Ok((_n, _)) => TestResult::Fail("large datagram length mismatch"),
        Err(_) => TestResult::Fail("large datagram recv failed"),
    }
}
kernel_test_in!("net/udp", smoke_udp_large_datagram_under_mtu);

fn smoke_udp_reuseport_load_balance() -> TestResult {
    let port = 59015u16;
    let addr = SocketAddrV4::new([0, 0, 0, 0], port);
    let opts = UdpOptions {
        reuseport: true,
        ..Default::default()
    };
    let s1 = match udp_bind(addr, opts.clone()) {
        Ok(s) => s,
        Err(_) => return TestResult::Fail("s1 bind failed"),
    };
    let s2 = match udp_bind(addr, opts) {
        Ok(s) => s,
        Err(_) => {
            udp_close(&s1);
            return TestResult::Fail("s2 bind failed");
        }
    };

    // Deliver 4 datagrams; round-robin should give 2 to each socket.
    for i in 0..4u8 {
        let mut seg = [0u8; 9];
        seg[0..2].copy_from_slice(&9001u16.to_be_bytes());
        seg[2..4].copy_from_slice(&port.to_be_bytes());
        seg[4..6].copy_from_slice(&(9u16).to_be_bytes());
        seg[8] = i;
        deliver(
            [10, 0, 0, 1],
            [0, 0, 0, 0],
            &seg,
            RxIpMeta {
                ttl: 64,
                tos: 0,
                options: Default::default(),
                sum: Default::default(),
            },
        );
    }

    let q1 = s1.rx_queue.lock().len();
    let q2 = s2.rx_queue.lock().len();
    udp_close(&s1);
    udp_close(&s2);

    if q1 + q2 != 4 {
        return TestResult::Fail("total datagram count wrong after load-balance");
    }
    if q1 == 0 || q2 == 0 {
        return TestResult::Fail("load-balance delivered all frames to one socket");
    }
    TestResult::Pass
}
kernel_test_in!("net/udp", smoke_udp_reuseport_load_balance);

/// `deliver` accepts a 1000-byte datagram — the size a reassembled
/// datagram typically arrives at — and queues it intact.
///
/// This exercises the UDP layer only: the segment is built whole and handed
/// straight to `deliver`, so nothing here touches IP fragments. IPv4
/// reassembly itself (`ip_defrag`, reached from `handle_ipv4`) is covered by
/// `ip_fragment_tests.rs`, which injects real fragments through the RX path.
fn smoke_udp_deliver_accepts_large_datagram() -> TestResult {
    let port = 59016u16;
    let sock = match udp_bind(SocketAddrV4::new([0, 0, 0, 0], port), UdpOptions::default()) {
        Ok(s) => s,
        Err(_) => return TestResult::Fail("bind failed"),
    };

    // A 1000-byte payload, delivered as one whole segment.
    let payload: alloc::vec::Vec<u8> = (0u8..200).cycle().take(1000).collect();

    let total_udp = UDP_HDR_LEN + payload.len();
    let mut seg = alloc::vec![0u8; total_udp];
    seg[0..2].copy_from_slice(&9001u16.to_be_bytes()); // src port
    seg[2..4].copy_from_slice(&port.to_be_bytes()); // dst port
    seg[4..6].copy_from_slice(&(total_udp as u16).to_be_bytes()); // length
    seg[6..8].copy_from_slice(&[0, 0]); // checksum (optional)
    seg[UDP_HDR_LEN..].copy_from_slice(&payload);

    deliver(
        [10, 0, 0, 5],
        [0, 0, 0, 0],
        &seg,
        RxIpMeta {
            ttl: 64,
            tos: 0,
            options: Default::default(),
            sum: Default::default(),
        },
    );

    let mut buf = alloc::vec![0u8; 1100];
    let result = udp_recv(&sock, &mut buf);
    udp_close(&sock);
    match result {
        Ok((n, _src)) => {
            if n != payload.len() {
                return TestResult::Fail("datagram length mismatch");
            }
            if buf[..n] != payload[..] {
                return TestResult::Fail("datagram payload mismatch");
            }
            TestResult::Pass
        }
        Err(_) => TestResult::Fail("recv failed after deliver"),
    }
}
kernel_test_in!("net/udp", smoke_udp_deliver_accepts_large_datagram);

/// IP_TTL setsockopt: verify the option field is stored correctly.
/// (Wire verification requires a real iface; this tests the option state.)
fn smoke_udp_ip_ttl_tos_setsockopt() -> TestResult {
    let port = 59017u16;
    let sock = match udp_bind(SocketAddrV4::new([0, 0, 0, 0], port), UdpOptions::default()) {
        Ok(s) => s,
        Err(_) => return TestResult::Fail("bind failed"),
    };
    udp_setsockopt(&sock, UdpSockOpt::IpTtl(128));
    udp_setsockopt(&sock, UdpSockOpt::IpTos(0x10)); // DSCP AF11
    let opts = sock.options.lock();
    let ttl_ok = opts.ip_ttl == 128;
    let tos_ok = opts.ip_tos == 0x10;
    drop(opts);
    udp_close(&sock);
    if !ttl_ok {
        return TestResult::Fail("IP_TTL not stored correctly");
    }
    if !tos_ok {
        return TestResult::Fail("IP_TOS not stored correctly");
    }
    TestResult::Pass
}
kernel_test_in!("net/udp", smoke_udp_ip_ttl_tos_setsockopt);

/// A UDP segment `sport → dport` carrying `payload`, checksum disabled.
fn seg(sport: u16, dport: u16, payload: &[u8]) -> alloc::vec::Vec<u8> {
    let mut v = alloc::vec![0u8; UDP_HDR_LEN + payload.len()];
    v[0..2].copy_from_slice(&sport.to_be_bytes());
    v[2..4].copy_from_slice(&dport.to_be_bytes());
    v[4..6].copy_from_slice(&((UDP_HDR_LEN + payload.len()) as u16).to_be_bytes());
    v[UDP_HDR_LEN..].copy_from_slice(payload);
    v
}

/// Malformed length fields are dropped, trailing padding is trimmed
/// (`__udp4_lib_rcv`, `net/ipv4/udp.c:2412-2418`).
fn smoke_udp_deliver_validates_length_field() -> TestResult {
    let port = 59020u16;
    let sock = match udp_bind(SocketAddrV4::new([0, 0, 0, 0], port), UdpOptions::default()) {
        Ok(s) => s,
        Err(_) => return TestResult::Fail("bind failed"),
    };
    let mut buf = [0u8; 64];
    // Shorter than a header: ignored.
    deliver(
        [10, 0, 0, 1],
        [0, 0, 0, 0],
        &[0u8; 7],
        RxIpMeta {
            ttl: 64,
            tos: 0,
            options: Default::default(),
            sum: Default::default(),
        },
    );
    // Length field bigger than the segment: short packet, dropped.
    let mut long = seg(9001, port, b"data");
    long[4..6].copy_from_slice(&100u16.to_be_bytes());
    deliver(
        [10, 0, 0, 1],
        [0, 0, 0, 0],
        &long,
        RxIpMeta {
            ttl: 64,
            tos: 0,
            options: Default::default(),
            sum: Default::default(),
        },
    );
    // Length field smaller than the header: dropped.
    let mut tiny = seg(9001, port, b"data");
    tiny[4..6].copy_from_slice(&4u16.to_be_bytes());
    deliver(
        [10, 0, 0, 1],
        [0, 0, 0, 0],
        &tiny,
        RxIpMeta {
            ttl: 64,
            tos: 0,
            options: Default::default(),
            sum: Default::default(),
        },
    );
    if udp_recv(&sock, &mut buf) != Err(UdpError::WouldBlock) {
        udp_close(&sock);
        return TestResult::Fail("a malformed datagram was queued");
    }
    // Link-layer padding after the datagram: trimmed to the length field.
    let mut padded = seg(9001, port, b"abc");
    padded.extend_from_slice(&[0xEE; 5]);
    deliver(
        [10, 0, 0, 1],
        [0, 0, 0, 0],
        &padded,
        RxIpMeta {
            ttl: 64,
            tos: 0,
            options: Default::default(),
            sum: Default::default(),
        },
    );
    let r = udp_recv(&sock, &mut buf);
    udp_close(&sock);
    match r {
        Ok((3, _)) if &buf[..3] == b"abc" => TestResult::Pass,
        _ => TestResult::Fail("padding was not trimmed to the UDP length field"),
    }
}
kernel_test_in!("net/udp", smoke_udp_deliver_validates_length_field);

/// A short receive buffer gets the head of the datagram; the rest is gone.
fn smoke_udp_recv_truncates_to_buffer() -> TestResult {
    let port = 59021u16;
    let sock = match udp_bind(SocketAddrV4::new([0, 0, 0, 0], port), UdpOptions::default()) {
        Ok(s) => s,
        Err(_) => return TestResult::Fail("bind failed"),
    };
    deliver(
        [10, 0, 0, 1],
        [0, 0, 0, 0],
        &seg(9001, port, b"0123456789"),
        RxIpMeta {
            ttl: 64,
            tos: 0,
            options: Default::default(),
            sum: Default::default(),
        },
    );
    let mut small = [0u8; 4];
    let first = udp_recv(&sock, &mut small);
    let second = udp_recv(&sock, &mut [0u8; 16]);
    udp_close(&sock);
    if first != Ok((4, SocketAddrV4::new([10, 0, 0, 1], 9001))) || &small != b"0123" {
        return TestResult::Fail("truncated recv did not return the first 4 bytes and source");
    }
    if second != Err(UdpError::WouldBlock) {
        return TestResult::Fail("the truncated remainder was left queued");
    }
    TestResult::Pass
}
kernel_test_in!("net/udp", smoke_udp_recv_truncates_to_buffer);

/// Disconnect lifts the connected-peer filter.
fn smoke_udp_disconnect_accepts_any_peer() -> TestResult {
    let port = 59022u16;
    let sock = match udp_bind(SocketAddrV4::new([0, 0, 0, 0], port), UdpOptions::default()) {
        Ok(s) => s,
        Err(_) => return TestResult::Fail("bind failed"),
    };
    udp_connect(&sock, SocketAddrV4::new([10, 0, 0, 2], 9002));
    deliver(
        [10, 0, 0, 2],
        [0, 0, 0, 0],
        &seg(9002, port, b"p"),
        RxIpMeta {
            ttl: 64,
            tos: 0,
            options: Default::default(),
            sum: Default::default(),
        },
    );
    deliver(
        [10, 0, 0, 3],
        [0, 0, 0, 0],
        &seg(9003, port, b"x"),
        RxIpMeta {
            ttl: 64,
            tos: 0,
            options: Default::default(),
            sum: Default::default(),
        },
    );
    let mut buf = [0u8; 4];
    let peer_ok = udp_recv(&sock, &mut buf) == Ok((1, SocketAddrV4::new([10, 0, 0, 2], 9002)));
    let filtered = udp_recv(&sock, &mut buf) == Err(UdpError::WouldBlock);
    udp_disconnect(&sock);
    deliver(
        [10, 0, 0, 3],
        [0, 0, 0, 0],
        &seg(9003, port, b"y"),
        RxIpMeta {
            ttl: 64,
            tos: 0,
            options: Default::default(),
            sum: Default::default(),
        },
    );
    let after = udp_recv(&sock, &mut buf);
    udp_close(&sock);
    if !peer_ok {
        return TestResult::Fail("connected socket did not receive from its peer");
    }
    if !filtered {
        return TestResult::Fail("connected socket received from a stranger");
    }
    if after != Ok((1, SocketAddrV4::new([10, 0, 0, 3], 9003))) {
        return TestResult::Fail("disconnected socket still filters");
    }
    TestResult::Pass
}
kernel_test_in!("net/udp", smoke_udp_disconnect_accepts_any_peer);

/// `udp_send` with no destination on an unconnected socket is refused.
fn smoke_udp_send_unconnected_without_peer_fails() -> TestResult {
    let sock = match udp_bind(
        SocketAddrV4::new([0, 0, 0, 0], 59023),
        UdpOptions::default(),
    ) {
        Ok(s) => s,
        Err(_) => return TestResult::Fail("bind failed"),
    };
    let r = udp_send(&sock, b"x", None);
    udp_close(&sock);
    if r != Err(UdpError::InvalidSocket) {
        return TestResult::Fail("send without a destination did not fail");
    }
    TestResult::Pass
}
kernel_test_in!("net/udp", smoke_udp_send_unconnected_without_peer_fails);

/// The 65507-byte ceiling holds even with a larger SO_SNDBUF
/// (`__ip_append_data`, `net/ipv4/ip_output.c:992-995`) — otherwise the
/// 16-bit UDP/IP length fields would wrap — and SO_SNDBUF itself is honoured.
fn smoke_udp_send_size_limits() -> TestResult {
    let sock = match udp_bind(
        SocketAddrV4::new([0, 0, 0, 0], 59024),
        UdpOptions::default(),
    ) {
        Ok(s) => s,
        Err(_) => return TestResult::Fail("bind failed"),
    };
    let dst = Some(SocketAddrV4::new([10, 0, 0, 2], 9));
    udp_setsockopt(&sock, UdpSockOpt::SndBuf(200_000));
    let big = alloc::vec![0u8; UDP_MAX_PAYLOAD + 1];
    let over_ip = udp_send(&sock, &big, dst);
    udp_setsockopt(&sock, UdpSockOpt::SndBuf(10));
    let over_sndbuf = udp_send(&sock, &big[..11], dst);
    udp_close(&sock);
    if over_ip != Err(UdpError::MsgTooLong) {
        return TestResult::Fail("a 65508-byte payload was not refused");
    }
    if over_sndbuf != Err(UdpError::MsgTooLong) {
        return TestResult::Fail("a payload over SO_SNDBUF was not refused");
    }
    TestResult::Pass
}
kernel_test_in!("net/udp", smoke_udp_send_size_limits);

/// ICMP errors land on the socket whose local addr/port sent the datagram;
/// peek leaves them queued, recv drains them.
fn smoke_udp_icmp_error_queue() -> TestResult {
    let local = [10, 0, 0, 5];
    let sock = match udp_bind(SocketAddrV4::new(local, 59025), UdpOptions::default()) {
        Ok(s) => s,
        Err(_) => return TestResult::Fail("bind failed"),
    };
    let err = SockError {
        icmp_type: 3,
        icmp_code: 3,
        from_ip: [10, 0, 0, 9],
    };
    // Wrong local address: not ours.
    deliver_icmp_error([10, 0, 0, 6], 59025, err.clone());
    let none = udp_err_peek(&sock).is_none();
    deliver_icmp_error(local, 59025, err);
    let peeked = udp_err_peek(&sock).map(|e| (e.icmp_type, e.icmp_code));
    let got = udp_err_recv(&sock).map(|e| e.from_ip);
    let drained = udp_err_recv(&sock).is_none();
    udp_close(&sock);
    if !none {
        return TestResult::Fail("an error for another local address was queued");
    }
    if peeked != Some((3, 3)) {
        return TestResult::Fail("peek did not show the queued error");
    }
    if got != Some([10, 0, 0, 9]) || !drained {
        return TestResult::Fail("recv did not drain exactly the one error");
    }
    TestResult::Pass
}
kernel_test_in!("net/udp", smoke_udp_icmp_error_queue);

/// `/proc/net/udp` rows: state 7 (CLOSE) unconnected, 1 (ESTABLISHED)
/// connected with the remote filled in, and the rx queue depth.
fn smoke_udp_snapshot_rows() -> TestResult {
    let port = 59026u16;
    let sock = match udp_bind(SocketAddrV4::new([0, 0, 0, 0], port), UdpOptions::default()) {
        Ok(s) => s,
        Err(_) => return TestResult::Fail("bind failed"),
    };
    let row = |p: u16| snapshot().into_iter().find(|r| r.local_port == p);
    let unconnected = row(port);
    udp_connect(&sock, SocketAddrV4::new([10, 0, 0, 2], 9002));
    deliver(
        [10, 0, 0, 2],
        [0, 0, 0, 0],
        &seg(9002, port, b"q"),
        RxIpMeta {
            ttl: 64,
            tos: 0,
            options: Default::default(),
            sum: Default::default(),
        },
    );
    let connected = row(port);
    udp_close(&sock);
    let gone = row(port).is_none();
    match unconnected {
        Some(r) if r.state_code == 0x07 && r.remote_port == 0 && r.rx_queue == 0 => {}
        _ => return TestResult::Fail("unconnected row is not CLOSE with an empty queue"),
    }
    match connected {
        Some(r)
            if r.state_code == 0x01
                && r.remote_addr == [10, 0, 0, 2]
                && r.remote_port == 9002
                && r.rx_queue == 1 => {}
        _ => {
            return TestResult::Fail("connected row is not ESTABLISHED with the peer and 1 queued")
        }
    }
    if !gone {
        return TestResult::Fail("closed socket still listed");
    }
    TestResult::Pass
}
kernel_test_in!("net/udp", smoke_udp_snapshot_rows);

/// Network namespaces are separate port spaces: the same port binds in two
/// namespaces, a datagram reaches only its own namespace's socket, and
/// tearing a namespace down removes its sockets.
fn smoke_udp_namespace_isolation() -> TestResult {
    const NS: u64 = 0x5EED_0001;
    let port = 59027u16;
    let any = SocketAddrV4::new([0, 0, 0, 0], port);
    let host = match udp_bind(any, UdpOptions::default()) {
        Ok(s) => s,
        Err(_) => return TestResult::Fail("host bind failed"),
    };
    let guest = match udp_bind_in(NS, any, UdpOptions::default()) {
        Ok(s) => s,
        Err(_) => {
            udp_close(&host);
            return TestResult::Fail("same port in another namespace was refused");
        }
    };
    deliver_in(
        NS,
        [10, 0, 0, 1],
        [0, 0, 0, 0],
        &seg(9001, port, b"g"),
        RxIpMeta {
            ttl: 64,
            tos: 0,
            options: Default::default(),
            sum: Default::default(),
        },
        0,
    );
    let mut buf = [0u8; 4];
    let host_empty = udp_recv(&host, &mut buf) == Err(UdpError::WouldBlock);
    let guest_got = udp_recv(&guest, &mut buf).is_ok();
    remove_namespace(NS);
    let torn_down = snapshot_in(NS).is_empty();
    udp_close(&host);
    if !host_empty {
        return TestResult::Fail("a datagram crossed into the host namespace");
    }
    if !guest_got {
        return TestResult::Fail("the namespace's own socket did not receive");
    }
    if !torn_down {
        return TestResult::Fail("remove_namespace left sockets behind");
    }
    TestResult::Pass
}
kernel_test_in!("net/udp", smoke_udp_namespace_isolation);

/// SO_BINDTODEVICE on receive — `compute_score` (`net/ipv4/udp.c:401-406`):
/// a socket pinned to another device is not a candidate, and one pinned to
/// the arrival device outranks an unbound one.
fn smoke_udp_bindtodevice_rx_scoring() -> TestResult {
    let port = 59028u16;
    let any = SocketAddrV4::new([0, 0, 0, 0], port);
    let opts = UdpOptions {
        reuseport: true,
        ..Default::default()
    };
    let (Ok(unbound), Ok(pinned)) = (udp_bind(any, opts.clone()), udp_bind(any, opts)) else {
        return TestResult::Fail("reuseport binds failed");
    };
    udp_setsockopt(&pinned, UdpSockOpt::BindToDevice(5));
    let mut buf = [0u8; 4];
    let mut take = |s: &Arc<UdpSocket>| udp_recv(s, &mut buf).is_ok();
    // Arrived on device 5: the pinned socket wins every time.
    for _ in 0..4 {
        deliver_in(
            0,
            [10, 0, 0, 1],
            [0, 0, 0, 0],
            &seg(9001, port, b"5"),
            RxIpMeta {
                ttl: 64,
                tos: 0,
                options: Default::default(),
                sum: Default::default(),
            },
            5,
        );
    }
    let pinned_all = (0..4).all(|_| take(&pinned)) && !take(&unbound);
    // Arrived on device 6: the pinned socket is not a candidate.
    deliver_in(
        0,
        [10, 0, 0, 1],
        [0, 0, 0, 0],
        &seg(9001, port, b"6"),
        RxIpMeta {
            ttl: 64,
            tos: 0,
            options: Default::default(),
            sum: Default::default(),
        },
        6,
    );
    let unbound_got = take(&unbound) && !take(&pinned);
    udp_close(&unbound);
    udp_close(&pinned);
    if !pinned_all {
        return TestResult::Fail("a device-bound socket did not outrank the unbound one");
    }
    if !unbound_got {
        return TestResult::Fail("traffic from another device reached the device-bound socket");
    }
    TestResult::Pass
}
kernel_test_in!("net/udp", smoke_udp_bindtodevice_rx_scoring);

/// close() frees the port for a new bind.
fn smoke_udp_close_frees_port() -> TestResult {
    let addr = SocketAddrV4::new([127, 0, 0, 1], 59029);
    let Ok(a) = udp_bind(addr, UdpOptions::default()) else {
        return TestResult::Fail("bind failed");
    };
    udp_close(&a);
    match udp_bind(addr, UdpOptions::default()) {
        Ok(b) => {
            udp_close(&b);
            TestResult::Pass
        }
        Err(_) => TestResult::Fail("port still taken after close"),
    }
}
kernel_test_in!("net/udp", smoke_udp_close_frees_port);

/// A smoke's interface, removed with its addresses when the smoke returns.
/// A device left behind keeps its IPv4 address local to the namespace, so
/// a later smoke whose peer uses that address sees it as a local sender:
/// `arp_process` → `ip_route_input_noref` → `fib_validate_source` refuses
/// it and the peer's ARP requests go unanswered.
struct TestIface {
    name: &'static str,
    addrs: &'static [([u8; 4], u8)],
}
impl Drop for TestIface {
    fn drop(&mut self) {
        for &(addr, prefix_len) in self.addrs {
            iface::del_addr(self.name, addr, prefix_len);
        }
        iface::unregister(self.name);
    }
}

/// Broadcast classification (`RTCF_BROADCAST`): the limited broadcast and a
/// local subnet's `prefix | ~mask` (`fib_add_ifaddr`,
/// `net/ipv4/fib_frontend.c:1147`) — not a host address that merely ends in
/// .255, and not a /31's "broadcast".
fn smoke_udp_broadcast_classification() -> TestResult {
    const IFACE: &str = "udpbc0";
    iface::register(IFACE, [0x02, 0, 0, 0, 0xBC, 0], |_, _| Ok(()));
    let _iface = TestIface {
        name: IFACE,
        addrs: &[([10, 91, 0, 2], 16), ([10, 92, 0, 0], 31)],
    };
    iface::add_addr(IFACE, [10, 91, 0, 2], 16);
    iface::add_addr(IFACE, [10, 92, 0, 0], 31);
    let checks = [
        ([255, 255, 255, 255], true),
        ([10, 91, 255, 255], true),
        ([10, 91, 1, 255], false),
        ([10, 92, 0, 1], false),
    ];
    let ok = checks
        .iter()
        .all(|(ip, want)| iface::is_broadcast_in(0, *ip) == *want);
    // And udp_send enforces it: the directed broadcast needs SO_BROADCAST.
    let sock = match udp_bind(
        SocketAddrV4::new([0, 0, 0, 0], 59030),
        UdpOptions::default(),
    ) {
        Ok(s) => s,
        Err(_) => return TestResult::Fail("bind failed"),
    };
    let r = udp_send(&sock, b"x", Some(SocketAddrV4::new([10, 91, 255, 255], 9)));
    udp_close(&sock);
    iface::del_addr(IFACE, [10, 91, 0, 2], 16);
    iface::del_addr(IFACE, [10, 92, 0, 0], 31);
    if !ok {
        return TestResult::Fail("broadcast classification is wrong");
    }
    if r != Err(UdpError::NoBroadcastPermission) {
        return TestResult::Fail("directed broadcast without SO_BROADCAST was not refused");
    }
    TestResult::Pass
}
kernel_test_in!("net/udp", smoke_udp_broadcast_classification);

static WIRE_CAPTURE: IrqSafeSpinLock<TcbVec<Vec<u8>>> = IrqSafeSpinLock::new(TcbVec::new());

fn wire_capture_send(frame: &[u8], _meta: crate::TxMeta) -> Result<(), ()> {
    WIRE_CAPTURE.lock().push(frame.to_vec());
    Ok(())
}

/// The frame `udp_send` puts on the wire: valid IPv4 header and checksum,
/// IP_TTL / IP_TOS applied, UDP ports, length and a checksum that verifies
/// over the pseudo-header (RFC 768).
fn smoke_udp_send_wire_frame_is_well_formed() -> TestResult {
    const IFACE: &str = "udpwire0";
    const LOCAL: [u8; 4] = [10, 93, 0, 2];
    const PEER: [u8; 4] = [10, 93, 0, 9];
    const PEER_MAC: [u8; 6] = [0x02, 0, 0, 0, 0x93, 9];
    iface::register(IFACE, [0x02, 0, 0, 0, 0x93, 2], wire_capture_send);
    let _iface = TestIface {
        name: IFACE,
        addrs: &[(LOCAL, 24)],
    };
    iface::set_iface_ipv4(IFACE, LOCAL, LOCAL);
    iface::add_addr(IFACE, LOCAL, 24);
    crate::arp_cache::insert(IFACE, PEER, PEER_MAC);
    WIRE_CAPTURE.lock().clear();

    let sock = match udp_bind(SocketAddrV4::new(LOCAL, 59031), UdpOptions::default()) {
        Ok(s) => s,
        Err(_) => return TestResult::Fail("bind failed"),
    };
    udp_setsockopt(&sock, UdpSockOpt::IpTtl(33));
    udp_setsockopt(&sock, UdpSockOpt::IpTos(0x28));
    let sent = udp_send(&sock, b"wire!", Some(SocketAddrV4::new(PEER, 5353)));
    udp_close(&sock);
    if sent != Ok(5) {
        return TestResult::Fail("udp_send to an on-link peer failed");
    }
    let frames = core::mem::take(&mut *WIRE_CAPTURE.lock());
    let Some(f) = frames.first() else {
        return TestResult::Fail("no frame reached the interface");
    };
    if f.len() != ETH_HDR_LEN + IPV4_HDR_LEN + UDP_HDR_LEN + 5 {
        return TestResult::Fail("frame length is not eth + ip + udp + payload");
    }
    if f[0..6] != PEER_MAC || u16::from_be_bytes([f[12], f[13]]) != ETHERTYPE_IPV4 {
        return TestResult::Fail("ethernet header is wrong");
    }
    let ip = &f[ETH_HDR_LEN..ETH_HDR_LEN + IPV4_HDR_LEN];
    if ip[0] != 0x45 || ip[1] != 0x28 || ip[8] != 33 || ip[9] != IP_PROTO_UDP {
        return TestResult::Fail("IPv4 version/IHL, TOS, TTL or protocol is wrong");
    }
    if ip_checksum(ip) != 0 {
        return TestResult::Fail("IPv4 header checksum does not verify");
    }
    if ip[12..16] != LOCAL || ip[16..20] != PEER {
        return TestResult::Fail("IPv4 addresses are wrong");
    }
    let udp = &f[ETH_HDR_LEN + IPV4_HDR_LEN..];
    let h = UdpHeader::decode(udp).unwrap_or_default();
    if h.src_port != 59031 || h.dst_port != 5353 || h.length as usize != udp.len() {
        return TestResult::Fail("UDP ports or length are wrong");
    }
    // Zero means "no checksum" on the wire; the sender always computes one
    // (and sends 0xFFFF for a computed 0, RFC 768).
    if h.checksum == 0 || crate::pkt_udp::verify_ipv4(LOCAL, PEER, udp).is_err() {
        return TestResult::Fail("UDP checksum does not verify");
    }
    if &udp[UDP_HDR_LEN..] != b"wire!" {
        return TestResult::Fail("payload is wrong");
    }
    TestResult::Pass
}
kernel_test_in!("net/udp", smoke_udp_send_wire_frame_is_well_formed);

/// IP_MTU_DISCOVER drives the IPv4 Don't-Fragment bit (P-F/QUIC): `DO` keeps
/// DF set (QUIC needs its probes unfragmented), `DONT` clears it. The DF bit
/// is bit 0x40 of IP-header byte 6.
fn smoke_udp_pmtudisc_controls_df() -> TestResult {
    const IFACE: &str = "udpdf0";
    const LOCAL: [u8; 4] = [10, 94, 0, 2];
    const PEER: [u8; 4] = [10, 94, 0, 9];
    const PEER_MAC: [u8; 6] = [0x02, 0, 0, 0, 0x94, 9];
    iface::register(IFACE, [0x02, 0, 0, 0, 0x94, 2], wire_capture_send);
    let _iface = TestIface {
        name: IFACE,
        addrs: &[(LOCAL, 24)],
    };
    iface::set_iface_ipv4(IFACE, LOCAL, LOCAL);
    iface::add_addr(IFACE, LOCAL, 24);
    crate::arp_cache::insert(IFACE, PEER, PEER_MAC);

    // Send once per pmtudisc setting and report the DF bit the frame carried.
    let df_for = |pmtudisc: i32, port: u16| -> Option<bool> {
        WIRE_CAPTURE.lock().clear();
        let opts = UdpOptions {
            ip_pmtudisc: pmtudisc,
            ..UdpOptions::default()
        };
        let sock = udp_bind(SocketAddrV4::new(LOCAL, port), opts).ok()?;
        let sent = udp_send(&sock, b"df", Some(SocketAddrV4::new(PEER, 5353)));
        udp_close(&sock);
        if sent != Ok(2) {
            return None;
        }
        let frames = core::mem::take(&mut *WIRE_CAPTURE.lock());
        frames.first().map(|f| f[ETH_HDR_LEN + 6] & 0x40 != 0)
    };

    // IP_PMTUDISC_DO (2) and the WANT (1) default both set DF.
    if df_for(2, 59040) != Some(true) {
        return TestResult::Fail("IP_PMTUDISC_DO did not set the DF bit");
    }
    if df_for(1, 59041) != Some(true) {
        return TestResult::Fail("IP_PMTUDISC_WANT (default) did not set the DF bit");
    }
    // IP_PMTUDISC_DONT (0) clears DF so the datagram may fragment.
    if df_for(0, 59042) != Some(false) {
        return TestResult::Fail("IP_PMTUDISC_DONT did not clear the DF bit");
    }
    // `__ip_make_skb`: PROBE (3) sets DF like DO; INTERFACE (4) and OMIT (5)
    // are not `ip_dont_fragment`, so they send without DF (INTERFACE is
    // still limited to the device MTU, which these 2 bytes fit).
    if df_for(3, 59043) != Some(true) {
        return TestResult::Fail("IP_PMTUDISC_PROBE did not set the DF bit");
    }
    if df_for(4, 59044) != Some(false) {
        return TestResult::Fail("IP_PMTUDISC_INTERFACE set the DF bit");
    }
    if df_for(5, 59045) != Some(false) {
        return TestResult::Fail("IP_PMTUDISC_OMIT set the DF bit");
    }
    TestResult::Pass
}
kernel_test_in!("net/udp", smoke_udp_pmtudisc_controls_df);

/// `ip_src_override` (an IP_PKTINFO `ipi_spec_dst` on send) replaces the egress
/// interface's address as the datagram's source — QUIC source pinning (Fix 2).
fn smoke_udp_ip_src_override() -> TestResult {
    const IFACE: &str = "udpsrc0";
    const LOCAL: [u8; 4] = [10, 95, 0, 2];
    const OVERRIDE: [u8; 4] = [10, 95, 0, 7];
    const PEER: [u8; 4] = [10, 95, 0, 9];
    const PEER_MAC: [u8; 6] = [0x02, 0, 0, 0, 0x95, 9];
    iface::register(IFACE, [0x02, 0, 0, 0, 0x95, 2], wire_capture_send);
    let _iface = TestIface {
        name: IFACE,
        addrs: &[(LOCAL, 24)],
    };
    iface::set_iface_ipv4(IFACE, LOCAL, LOCAL);
    iface::add_addr(IFACE, LOCAL, 24);
    crate::arp_cache::insert(IFACE, PEER, PEER_MAC);
    WIRE_CAPTURE.lock().clear();

    let opts = UdpOptions {
        ip_src_override: Some(OVERRIDE),
        ..UdpOptions::default()
    };
    let sock = match udp_bind(SocketAddrV4::new(LOCAL, 59050), opts) {
        Ok(s) => s,
        Err(_) => return TestResult::Fail("bind failed"),
    };
    let sent = udp_send(&sock, b"src", Some(SocketAddrV4::new(PEER, 5353)));
    udp_close(&sock);
    if sent != Ok(3) {
        return TestResult::Fail("send failed");
    }
    let frames = core::mem::take(&mut *WIRE_CAPTURE.lock());
    let Some(f) = frames.first() else {
        return TestResult::Fail("no frame reached the interface");
    };
    let ip = &f[ETH_HDR_LEN..ETH_HDR_LEN + IPV4_HDR_LEN];
    if ip[12..16] != OVERRIDE {
        return TestResult::Fail("source IP was not the ip_src_override address");
    }
    if ip_checksum(ip) != 0 {
        return TestResult::Fail("IPv4 header checksum does not verify after override");
    }
    TestResult::Pass
}
kernel_test_in!("net/udp", smoke_udp_ip_src_override);

/// `SO_RCVLOWAT` readiness decision (#4093), pure for the
/// poll/recv paths: a socket is readable when queued bytes
/// reach the low-water mark; a mark of 0 or 1 is Linux's
/// default (any data readable), and a closed/error socket
/// is always readable so waiters wake to observe the error
/// instead of sleeping past it. Enforcing the mark in
/// poll/epoll/recv is the wiring remainder.
pub fn rcvlowat_readable(queued_bytes: usize, lowat: usize, closed_or_error: bool) -> bool {
    if closed_or_error {
        return true;
    }
    queued_bytes >= lowat.max(1)
}

#[cfg(test)]
mod w2l5_rcvlowat_tests {
    use super::rcvlowat_readable;

    #[test]
    fn lowat_readiness() {
        assert!(!rcvlowat_readable(0, 0, false));
        assert!(rcvlowat_readable(1, 0, false));
        assert!(rcvlowat_readable(1, 1, false));
        assert!(!rcvlowat_readable(99, 100, false));
        assert!(rcvlowat_readable(100, 100, false));
        assert!(rcvlowat_readable(0, 100, true));
    }
}
