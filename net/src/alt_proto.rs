// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Alternative socket protocols (#4092): AF_VSOCK loopback,
//! SCTP associations, DCCP connections, and MPTCP subflows.
//!
//! Each protocol gets a real endpoint registry with Linux
//! semantics at the level the datapath supports today: bind /
//! listen / connect / accept, stream byte queues (vsock, MPTCP),
//! message queues (SCTP DATA, DCCP datagrams, vsock dgram), and
//! shutdown/close teardown. Vsock CID 1 (local) and CID 2 (host,
//! looped back when no hypervisor transport is present) deliver
//! in-kernel; SCTP/DCCP/MPTCP endpoints keyed by (network namespace,
//! addr, port) deliver to local peers. The socket layer refuses a
//! destination that is not local with ENETUNREACH until a wire
//! transport binds them (the SCTP chunk codec in `pkt_sctp` is the
//! wire format). MPTCP connections carry one initial subflow plus
//! MP_JOIN-added subflows sharing the data sequence space.
//!
//! The address of an SCTP, DCCP or MPTCP endpoint is an IPv4 or an IPv6 one
//! ([`AltAddr`]). That of an AF_INET6 socket on `::` is both, unless it is
//! IPv6-only.
//!
//! Operations that bind or look up a name take the namespace the name
//! is in: for AF_VSOCK [`vsock_name_ns`], one set of names shared by every
//! network namespace whose `ns_mode` is "global".
//!
//! What waits at a receiver is limited. A stream send queues what fits: for
//! MPTCP the receiver's window and the sender's `SO_SNDBUF`, for AF_VSOCK the
//! smaller of the two `SO_VM_SOCKETS_BUFFER_SIZE`. An SCTP or DCCP message is
//! in the sender's `SO_SNDBUF` until the receiver's `SO_RCVBUF` has room for
//! it, and a send is refused with EAGAIN while that buffer is full. VMCI
//! datagrams, which are not reliable, are dropped at a full receiver instead.
//!
//! The syscall surface over this registry lives in
//! `userspace/src/socket/alt.rs`: `socket(AF_VSOCK, …)`,
//! `socket(AF_INET{,6}, SOCK_SEQPACKET/SOCK_STREAM, IPPROTO_SCTP)`,
//! `socket(AF_INET{,6}, SOCK_DGRAM, IPPROTO_DCCP)` and
//! `socket(AF_INET{,6}, SOCK_STREAM, IPPROTO_MPTCP)` create endpoints
//! here and bind/connect/listen/accept/send/recv/shutdown dispatch
//! onto the operations below.

extern crate alloc;

use crate::tcb_map::TcbMap;
use alloc::collections::{BTreeMap, BTreeSet, VecDeque};
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU32, Ordering};

use narf_lib::sync::IrqSafeSpinLock;
use narf_lib::tcb_map::{TcbChunks, TcbQueue};

use crate::ip_output::{get_random_u32, get_random_u32_below};
use crate::local_ports::{LocalPorts, PortSet};

mod place;
pub use place::AltAddr;
use place::Place;

/// Which alternative protocol an endpoint speaks.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AltKind {
    VsockStream,
    VsockSeqpacket,
    VsockDgram,
    Sctp,
    Dccp,
    Mptcp,
}

impl AltKind {
    /// Any AF_VSOCK socket.
    #[must_use]
    pub fn is_vsock(self) -> bool {
        matches!(
            self,
            Self::VsockStream | Self::VsockSeqpacket | Self::VsockDgram
        )
    }

    /// Its data waits in `rx_stream`: a byte stream, or the messages of an
    /// AF_VSOCK `SOCK_SEQPACKET` connection, which have the credit of a stream.
    fn is_stream(self) -> bool {
        matches!(self, Self::VsockStream | Self::VsockSeqpacket | Self::Mptcp)
    }

    /// The kind whose names this one shares (`vsock_bound_table` is for
    /// streams and `SOCK_SEQPACKET` sockets).
    fn name_kind(self) -> Self {
        match self {
            Self::VsockSeqpacket => Self::VsockStream,
            kind => kind,
        }
    }
}

const EPERM: i32 = 1;
const ENOMEM: i32 = 12;
const EBUSY: i32 = 16;
const EINVAL: i32 = 22;
const EADDRINUSE: i32 = 98;
const EADDRNOTAVAIL: i32 = 99;
const ECONNRESET: i32 = 104;
const ECONNREFUSED: i32 = 111;
const ENOTCONN: i32 = 107;
const EAGAIN: i32 = 11;
const EISCONN: i32 = 106;
const EPIPE: i32 = 32;
const EMSGSIZE: i32 = 90;

/// `SKB_TRUESIZE(0)`: what a queued message is charged besides its bytes.
const SKB_OVERHEAD: usize = 576;
/// `VMCI_MAX_DG_PAYLOAD_SIZE`: the largest AF_VSOCK datagram.
const VMCI_MAX_DG_PAYLOAD_SIZE: usize = 17 * 4096 - 24;
/// `sk_sndbuf` and `sk_rcvbuf` of a new socket (`sysctl_wmem_default`).
const DEFAULT_BUFFER: usize = 212_992;
/// `VSOCK_DEFAULT_BUFFER_SIZE` (net/vmw_vsock/af_vsock.c).
const VSOCK_DEFAULT_BUFFER_SIZE: u64 = 256 * 1024;

/// The `SO_VM_SOCKETS_*` options of an AF_VSOCK stream socket.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VsockOptions {
    pub buffer_size: u64,
    pub buffer_min_size: u64,
    pub buffer_max_size: u64,
    pub connect_timeout_ns: u64,
}

impl Default for VsockOptions {
    fn default() -> Self {
        Self {
            buffer_size: VSOCK_DEFAULT_BUFFER_SIZE,
            buffer_min_size: 128,
            buffer_max_size: VSOCK_DEFAULT_BUFFER_SIZE,
            connect_timeout_ns: 2_000_000_000,
        }
    }
}

impl VsockOptions {
    /// `vsock_update_buffer_size`: the size, within the minimum and maximum.
    pub fn set_buffer_size(&mut self, size: u64) {
        let size = size.min(self.buffer_max_size);
        self.buffer_size = size.max(self.buffer_min_size);
    }
}

/// A message that waits at its receiver.
#[derive(Clone, Debug)]
struct Message {
    /// (addr, port) of the sender, so `recvfrom` can name it.
    source: (AltAddr, u32),
    data: Vec<u8>,
    /// The endpoint whose send buffer it is in, until the receive buffer has
    /// room for it.
    charged_to: Option<u32>,
}

impl Message {
    fn truesize(&self) -> usize {
        self.data.len() + SKB_OVERHEAD
    }
}

#[derive(Clone, Debug)]
struct Endpoint {
    id: u32,
    kind: AltKind,
    /// The network namespace (addr, port) is a name in ([`vsock_name_ns`]).
    net_ns_id: u64,
    /// Its own address, and what else says which packets are for it.
    place: Place,
    port: u32,
    /// The address its packets are from, when it has any. That of an SCTP
    /// endpoint does not become its own.
    source: Option<AltAddr>,
    listening: bool,
    /// Explicitly (or autobind-) bound: owns its (addr, port) name.
    /// An accepted endpoint shares the listener's port without owning
    /// the name, so bind conflicts key off this, not the port alone.
    bound: bool,
    backlog: usize,
    peer: Option<u32>,
    /// (addr, port) of the peer of an SCTP, DCCP or MPTCP connection, which
    /// may be gone.
    peer_name: Option<(AltAddr, u32)>,
    /// Pending accepted endpoint ids (listener).
    pending: TcbQueue<u32>,
    /// Stream bytes received.
    rx_stream: VecDeque<u8>,
    /// The lengths of the messages in `rx_stream` (`VIRTIO_VSOCK_SEQ_EOM`), for
    /// `SOCK_SEQPACKET`.
    rx_lens: TcbQueue<u32>,
    /// Messages received, by their number. A message is in the receive buffer,
    /// or still in the send buffer of its sender (`charged_to`).
    rx_msgs: TcbMap<u64, Message>,
    /// The number of the next message.
    next_msg: u64,
    /// (receiver, number) of the messages in this endpoint's send buffer.
    in_flight: TcbMap<(u32, u64), ()>,
    /// Bytes in the receive buffer (`sk_rmem_alloc`).
    rmem: usize,
    /// Bytes of this endpoint's messages in its send buffer
    /// (`sk_wmem_alloc`), wherever they wait.
    wmem: usize,
    /// `SO_SNDBUF` and `SO_RCVBUF`.
    sndbuf: usize,
    rcvbuf: usize,
    vsock: VsockOptions,
    shutdown_rd: bool,
    shutdown_wr: bool,
    /// MPTCP subflow count (initial + joins).
    subflows: u32,
    /// SCTP verification tag / DCCP service code.
    tag: u32,
}

impl Endpoint {
    fn new(id: u32, kind: AltKind) -> Self {
        Self {
            id,
            kind,
            net_ns_id: 0,
            place: Place::default(),
            port: 0,
            source: None,
            listening: false,
            bound: false,
            backlog: 0,
            peer: None,
            peer_name: None,
            pending: TcbQueue::new(),
            rx_stream: VecDeque::new(),
            rx_lens: TcbQueue::new(),
            rx_msgs: TcbMap::new(),
            next_msg: 0,
            in_flight: TcbMap::new(),
            rmem: 0,
            wmem: 0,
            sndbuf: DEFAULT_BUFFER,
            rcvbuf: DEFAULT_BUFFER,
            vsock: VsockOptions::default(),
            shutdown_rd: false,
            shutdown_wr: false,
            subflows: if kind == AltKind::Mptcp { 1 } else { 0 },
            // A zero SCTP verification tag is only valid in INIT;
            // keep the association tag nonzero.
            tag: id.wrapping_mul(0x9e37_79b9) | 1,
        }
    }

    /// The bytes that the receiver takes off the hands of its senders:
    /// `sctp_association_init`'s `rwnd`, `tcp_win_from_space` at its default
    /// scale.
    fn window(&self) -> usize {
        self.rcvbuf / 2
    }

    /// How many bytes of a stream from `self` may wait at `dest`.
    fn stream_capacity(&self, dest: &Self) -> usize {
        if self.kind == AltKind::Mptcp {
            return dest.window().saturating_add(self.sndbuf);
        }
        // `virtio_transport_get_credit`. A buffer above the default counts as
        // the default, because nobody is charged for what is in it.
        let size = self.vsock.buffer_size.min(dest.vsock.buffer_size);
        size.min(VSOCK_DEFAULT_BUFFER_SIZE) as usize
    }

    /// Whether this endpoint has the port `port` of `net_ns_id` for the
    /// protocol of `kind`.
    fn has_port(&self, kind: AltKind, net_ns_id: u64, port: u32) -> bool {
        self.bound
            && self.kind.name_kind() == kind.name_kind()
            && self.net_ns_id == net_ns_id
            && self.port == port
    }

    /// Whether this endpoint keeps another one at `place` off `port`.
    fn keeps_off(&self, kind: AltKind, net_ns_id: u64, place: &Place, port: u32) -> bool {
        self.has_port(kind, net_ns_id, port) && self.place.conflicts(kind == AltKind::Sctp, place)
    }

    /// Whether what goes to (`addr`, `port`) of `net_ns_id` is for this
    /// endpoint.
    fn is_bound_to(&self, kind: AltKind, net_ns_id: u64, addr: AltAddr, port: u32) -> bool {
        self.has_port(kind, net_ns_id, port) && self.place.takes(kind == AltKind::Sctp, addr)
    }

    /// (addr, port) of its packets.
    fn sender(&self) -> (AltAddr, u32) {
        (self.source.unwrap_or(self.place.addr), self.port)
    }

    /// The address of its packets to `dest`.
    fn source_to(&self, dest: AltAddr) -> AltAddr {
        match self.place.addr {
            addr if addr.is_any() => dest.source_to(),
            addr => addr,
        }
    }

    /// The sender of message `msg`, which was in its send buffer, is gone. The
    /// receive buffer takes the message if it has room.
    fn adopt(&mut self, msg: u64) {
        if self.rmem >= self.rcvbuf {
            self.rx_msgs.remove(&msg);
        } else if let Some(message) = self.rx_msgs.get_mut(&msg) {
            message.charged_to = None;
            self.rmem += message.truesize();
        }
    }
}

/// The endpoints by their id.
type Registry = TcbMap<u32, Endpoint>;

/// `LAST_RESERVED_PORT` of vsock: the ports up to it need
/// CAP_NET_BIND_SERVICE.
pub const VSOCK_LAST_RESERVED_PORT: u32 = 1023;
/// Where the search for a vsock port goes on; 0 before the first one.
static VSOCK_PORT: AtomicU32 = AtomicU32::new(0);

/// `__vsock_bind_connectible` without a port: a random one at first, and then
/// the next one that is not `taken`.
fn pick_vsock_port(taken: impl Fn(u32) -> bool) -> Option<u32> {
    const FIRST: u32 = VSOCK_LAST_RESERVED_PORT + 1;
    const MAX_PORT_RETRIES: u32 = 24;
    // ENDPOINTS is locked, so nobody else counts.
    let mut port = match VSOCK_PORT.load(Ordering::Relaxed) {
        0 => FIRST + get_random_u32_below(u32::MAX - FIRST),
        next => next,
    };
    let mut found = None;
    for _ in 0..MAX_PORT_RETRIES {
        // VMADDR_PORT_ANY is no port.
        if port < FIRST || port == u32::MAX {
            port = FIRST;
        }
        let candidate = port;
        port += 1;
        if !taken(candidate) {
            found = Some(candidate);
            break;
        }
    }
    VSOCK_PORT.store(port, Ordering::Relaxed);
    found
}

/// The port the kernel gives endpoint `id` at `place` of `net_ns_id`, one that
/// nobody has there: of `ports` for the IP protocols (`sctp_get_port_local`,
/// `inet_csk_find_open_port`, or for a `connecting` one `__inet_hash_connect`),
/// any but the reserved ones for vsock.
fn pick_port(
    g: &Registry,
    id: u32,
    net_ns_id: u64,
    place: &Place,
    ports: &LocalPorts,
    connecting: bool,
) -> Option<u32> {
    let kind = g.get(&id)?.kind;
    let others = g
        .values()
        .filter(|e| e.id != id && e.keeps_off(kind, net_ns_id, place, e.port));
    if kind.is_vsock() {
        let taken: BTreeSet<u32> = others.map(|e| e.port).collect();
        return pick_vsock_port(|port| taken.contains(&port));
    }
    let mut taken = PortSet::default();
    others.for_each(|e| taken.insert(e.port as u16));
    let port = if kind == AltKind::Sctp {
        ports.udp_port(|port| taken.contains(port))
    } else if connecting {
        let start = (u64::from(get_random_u32()) << 32) | u64::from(get_random_u32());
        ports.connect_port(start, |port| taken.contains(port))
    } else {
        ports.bind_port(false, |port, _| taken.contains(port))
    };
    port.map(u32::from)
}

/// Give endpoint `id` a name if it has none, so that its peer at `dest` can
/// answer (`vsock_auto_bind`, `inet_autobind`). `None` when no port is left.
fn autobind(
    g: &mut Registry,
    id: u32,
    net_ns_id: u64,
    dest: AltAddr,
    ports: &LocalPorts,
) -> Option<()> {
    let me = g.get_mut(&id)?;
    let mut place = me.place;
    if me.kind.is_vsock() {
        if me.port == 0 && place.addr.is_any() {
            place.addr = AltAddr::Short(1); // VMADDR_CID_LOCAL
        }
    } else {
        let source = me.source_to(dest);
        me.source = Some(source);
        // `sctp_autobind` is a bind to any address.
        if me.kind != AltKind::Sctp {
            place.addr = source;
        }
    }
    if me.port != 0 {
        me.place = place;
        return Some(());
    }
    let port = pick_port(g, id, net_ns_id, &place, ports, true)?;
    let me = g.get_mut(&id)?;
    me.net_ns_id = net_ns_id;
    me.place = place;
    me.port = port;
    me.bound = true;
    Some(())
}

/// A copy of a message to queue, made before the registry is locked.
fn message_to_queue(kind: AltKind, data: &[u8], sndbuf: usize) -> Result<Vec<u8>, i32> {
    if data.len() > sndbuf || (kind == AltKind::VsockDgram && data.len() > VMCI_MAX_DG_PAYLOAD_SIZE)
    {
        return Err(EMSGSIZE);
    }
    let mut message = Vec::new();
    message.try_reserve_exact(data.len()).map_err(|_| ENOMEM)?;
    message.extend_from_slice(data);
    Ok(message)
}

/// Queue `data` from endpoint `from` at endpoint `dest`, which exists.
/// `EAGAIN` while the send buffer is full (`sctp_wait_for_sndbuf`); a VMCI
/// datagram that finds the receive buffer full is dropped (`sk_receive_skb`).
fn queue_message(g: &mut Registry, from: u32, dest: u32, data: Vec<u8>) -> Result<(), i32> {
    let me = g.get(&from).ok_or(EINVAL)?;
    let datagram = me.kind == AltKind::VsockDgram;
    if !datagram && me.wmem >= me.sndbuf {
        return Err(EAGAIN);
    }
    let message = Message {
        source: me.sender(),
        data,
        charged_to: (!datagram).then_some(from),
    };
    let truesize = message.truesize();
    let ep = g.get_mut(&dest).ok_or(ECONNREFUSED)?;
    if datagram {
        if ep.rmem >= ep.rcvbuf {
            return Ok(());
        }
        ep.rmem += truesize;
    }
    let msg = ep.next_msg;
    ep.next_msg += 1;
    ep.rx_msgs.insert(msg, message);
    if datagram {
        return Ok(());
    }
    if let Some(me) = g.get_mut(&from) {
        me.wmem += truesize;
        me.in_flight.insert((dest, msg), ());
    }
    fill_receive_buffer(g, dest);
    Ok(())
}

/// Take messages that wait at `dest` out of the send buffers they are in, in
/// order and as far as the receive buffer has room. Returns their senders,
/// which have room again.
fn fill_receive_buffer(g: &mut Registry, dest: u32) -> Vec<u32> {
    let Some(ep) = g.get_mut(&dest) else {
        return Vec::new();
    };
    let window = ep.window();
    let mut taken = TcbChunks::new();
    for (msg, message) in ep.rx_msgs.iter_mut() {
        if ep.rmem >= window {
            break;
        }
        let truesize = message.truesize();
        if let Some(sender) = message.charged_to.take() {
            ep.rmem += truesize;
            taken.push((sender, *msg, truesize));
        }
    }
    uncharge(g, dest, &taken)
}

/// Take messages of `dest`, given as (sender, number, bytes), out of the send
/// buffers they were in. Returns the senders that are still there.
fn uncharge<'a>(
    g: &mut Registry,
    dest: u32,
    taken: impl IntoIterator<Item = &'a (u32, u64, usize)>,
) -> Vec<u32> {
    let mut senders = BTreeSet::new();
    for (sender, msg, bytes) in taken {
        if let Some(ep) = g.get_mut(sender) {
            ep.wmem = ep.wmem.saturating_sub(*bytes);
            ep.in_flight.remove(&(dest, *msg));
            senders.insert(*sender);
        }
    }
    senders.into_iter().collect()
}

/// Whether a send of `ep` has room now, which `POLL_OUT` shows.
fn has_room(g: &Registry, ep: &Endpoint) -> bool {
    match ep.kind {
        AltKind::VsockDgram => true,
        AltKind::Sctp | AltKind::Dccp => ep.wmem < ep.sndbuf,
        AltKind::VsockStream | AltKind::VsockSeqpacket | AltKind::Mptcp => ep
            .peer
            .and_then(|peer| g.get(&peer))
            // One that takes no more, or is gone, fails a send at once.
            .filter(|dest| !dest.shutdown_rd)
            .is_none_or(|dest| dest.rx_stream.len() < ep.stream_capacity(dest)),
    }
}

/// Whether the AF_VSOCK sockets of a network namespace share their addresses
/// with those of other ones (`enum vsock_net_mode`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VsockNetMode {
    Global,
    Local,
}

/// `net.vsock.ns_mode` and `child_ns_mode` of a network namespace.
#[derive(Clone, Copy, Debug)]
struct VsockNet {
    mode: VsockNetMode,
    child_mode: VsockNetMode,
    /// `child_ns_mode` can be set once.
    child_mode_locked: bool,
}

const GLOBAL_VSOCK_NET: VsockNet = VsockNet {
    mode: VsockNetMode::Global,
    child_mode: VsockNetMode::Global,
    child_mode_locked: false,
};

/// The namespaces that differ from [`GLOBAL_VSOCK_NET`].
static VSOCK_NETS: IrqSafeSpinLock<TcbMap<u64, VsockNet>> = IrqSafeSpinLock::new(TcbMap::new());

fn vsock_net(net_ns_id: u64) -> VsockNet {
    let nets = VSOCK_NETS.lock();
    nets.get(&net_ns_id).copied().unwrap_or(GLOBAL_VSOCK_NET)
}

/// `vsock_net_init`: namespace `net_ns_id`, made by a task of `parent`, has the
/// `child_ns_mode` of that one.
pub fn vsock_net_init(parent: u64, net_ns_id: u64) {
    let mode = vsock_net(parent).child_mode;
    if mode == VsockNetMode::Local {
        let net = VsockNet {
            mode,
            child_mode: mode,
            child_mode_locked: false,
        };
        VSOCK_NETS.lock().insert(net_ns_id, net);
    }
}

/// Forget a network namespace that goes away.
pub(crate) fn remove_namespace(net_ns_id: u64) {
    VSOCK_NETS.lock().remove(&net_ns_id);
}

/// `net.vsock.ns_mode` and `child_ns_mode` of `net_ns_id`.
pub fn vsock_net_modes(net_ns_id: u64) -> (VsockNetMode, VsockNetMode) {
    let net = vsock_net(net_ns_id);
    (net.mode, net.child_mode)
}

/// `vsock_net_child_mode_string`: a "local" namespace makes no "global" ones
/// (`EPERM`), and the mode is set once (`EBUSY`).
pub fn set_vsock_child_mode(net_ns_id: u64, mode: VsockNetMode) -> Result<(), i32> {
    let mut nets = VSOCK_NETS.lock();
    let net = nets.entry(net_ns_id).or_insert(GLOBAL_VSOCK_NET);
    if net.mode == VsockNetMode::Local && mode == VsockNetMode::Global {
        return Err(EPERM);
    }
    if net.child_mode_locked && net.child_mode != mode {
        return Err(EBUSY);
    }
    net.child_mode = mode;
    net.child_mode_locked = true;
    Ok(())
}

/// The namespace that the AF_VSOCK names of a socket in `net_ns_id` are in
/// (`vsock_net_check_mode`): its own if that is "local", else the one that all
/// "global" ones share.
pub fn vsock_name_ns(net_ns_id: u64) -> u64 {
    match vsock_net(net_ns_id).mode {
        VsockNetMode::Local => net_ns_id,
        VsockNetMode::Global => 0,
    }
}

static ENDPOINTS: IrqSafeSpinLock<Registry> = IrqSafeSpinLock::new(TcbMap::new());
static NEXT_ID: AtomicU32 = AtomicU32::new(1);

/// Create an endpoint (`socket(AF_VSOCK/IPPROTO_SCTP/...)`).
pub fn alt_create(kind: AltKind) -> u32 {
    let id = NEXT_ID.fetch_add(1, Ordering::Relaxed);
    ENDPOINTS.lock().insert(id, Endpoint::new(id, kind));
    id
}

/// Endpoint `id`, which has just been created, is of an AF_INET6 socket, and an
/// IPv6-only one if `v6only`.
pub fn alt_set_inet6(id: u32, v6only: bool) {
    if let Some(ep) = ENDPOINTS.lock().get_mut(&id) {
        ep.place = Place {
            addr: AltAddr::V6([0; 16]),
            inet6: true,
            v6only,
        };
    }
}

/// `IPV6_V6ONLY` of the socket of endpoint `id`. False, with nothing changed,
/// once it has a port.
pub fn alt_set_v6only(id: u32, v6only: bool) -> bool {
    let mut g = ENDPOINTS.lock();
    match g.get_mut(&id).filter(|ep| ep.port == 0) {
        Some(ep) => {
            ep.place.v6only = v6only;
            true
        }
        None => false,
    }
}

/// Bind to (addr, port) of `net_ns_id`; port 0 picks one of `ports`.
pub fn alt_bind(
    id: u32,
    net_ns_id: u64,
    addr: impl Into<AltAddr>,
    port: u32,
    ports: &LocalPorts,
) -> Result<u32, i32> {
    let mut g = ENDPOINTS.lock();
    let ep = g.get(&id).ok_or(EINVAL)?;
    let (kind, already) = (ep.kind, ep.bound || ep.peer.is_some());
    let mut place = ep.place;
    place.addr = addr.into();
    if place.inet6 && place.v6only && matches!(place.addr, AltAddr::Short(_)) {
        return Err(EINVAL);
    }
    // `__inet6_bind`: one on an IPv6 address has nothing to do with IPv4 ones.
    if kind != AltKind::Sctp && matches!(place.addr, AltAddr::V6(_)) && !place.addr.is_any() {
        place.v6only = true;
    }
    // A second bind (or a bind of a connected/accepted endpoint) is
    // -EINVAL (`vsock_bind` / `__inet_bind` on a bound socket).
    if already {
        return Err(EINVAL);
    }
    let port = if port == 0 {
        pick_port(&g, id, net_ns_id, &place, ports, false).ok_or(if kind.is_vsock() {
            EADDRNOTAVAIL // `__vsock_bind_connectible`
        } else {
            EADDRINUSE
        })?
    } else {
        port
    };
    if g.values()
        .any(|e| e.id != id && e.keeps_off(kind, net_ns_id, &place, port))
    {
        return Err(EADDRINUSE);
    }
    let ep = g.get_mut(&id).ok_or(EINVAL)?;
    ep.net_ns_id = net_ns_id;
    ep.place = place;
    ep.port = port;
    ep.bound = true;
    Ok(port)
}

/// Listen with `backlog`, one more than which may wait (`sk_acceptq_is_full`).
pub fn alt_listen(id: u32, backlog: usize) -> Result<(), i32> {
    let mut g = ENDPOINTS.lock();
    let ep = g.get_mut(&id).ok_or(EINVAL)?;
    if ep.port == 0 {
        return Err(EINVAL);
    }
    ep.listening = true;
    ep.backlog = backlog;
    Ok(())
}

/// Connect to a listener / bound dgram endpoint of `net_ns_id`; the
/// caller made sure that `addr` is a local address there. Creates the
/// accepted peer endpoint for stream kinds. An unbound endpoint is given one
/// of `ports`.
pub fn alt_connect(
    id: u32,
    net_ns_id: u64,
    addr: impl Into<AltAddr>,
    port: u32,
    ports: &LocalPorts,
) -> Result<(), i32> {
    let mut g = ENDPOINTS.lock();
    let me = g.get(&id).ok_or(EINVAL)?;
    let kind = me.kind;
    if me.peer.is_some() {
        return Err(EISCONN);
    }
    let want_addr = looped_back(kind, addr.into());
    let listener = g
        .values()
        .find(|e| {
            e.id != id
                && e.is_bound_to(kind, net_ns_id, want_addr, port)
                && (e.listening || kind == AltKind::VsockDgram)
        })
        .ok_or(ECONNREFUSED)?;
    let listener_id = listener.id;
    if kind == AltKind::VsockDgram {
        // Datagram connect just records the peer. DCCP, though its
        // data is datagrams, is connection-oriented and queues an
        // accepted endpoint below like the stream kinds.
        autobind(&mut g, id, net_ns_id, want_addr, ports).ok_or(EADDRNOTAVAIL)?;
        if let Some(ep) = g.get_mut(&id) {
            ep.peer = Some(listener_id);
        }
        return Ok(());
    }
    // `virtio_transport_recv_pkt`: a stream does not connect to a
    // SOCK_SEQPACKET listener.
    if listener.kind != kind {
        return Err(ECONNRESET);
    }
    if listener.pending.len() > listener.backlog {
        return Err(match kind {
            // `virtio_transport_reset_no_sock`.
            AltKind::VsockStream | AltKind::VsockSeqpacket => ECONNRESET,
            // `sctp_sf_do_5_1D_ce` answers with an ABORT.
            AltKind::Sctp => ECONNREFUSED,
            _ => EAGAIN,
        });
    }
    // Stream: create the accepted endpoint. It has the buffers of the listener
    // (`sctp_copy_sock`, `__vsock_create`).
    let accepted_id = NEXT_ID.fetch_add(1, Ordering::Relaxed);
    let mut accepted = Endpoint {
        net_ns_id,
        place: listener.place,
        port: listener.port,
        peer: Some(id),
        sndbuf: listener.sndbuf,
        rcvbuf: listener.rcvbuf,
        vsock: listener.vsock,
        ..Endpoint::new(accepted_id, kind)
    };
    autobind(&mut g, id, net_ns_id, want_addr, ports).ok_or(match kind {
        // `sctp_autobind` failing is EAGAIN.
        AltKind::Sctp => EAGAIN,
        _ => EADDRNOTAVAIL,
    })?;
    if let Some(ep) = g.get_mut(&id) {
        ep.peer = Some(accepted_id);
        if !kind.is_vsock() {
            ep.peer_name = Some((want_addr, port));
            accepted.peer_name = Some(ep.sender());
            accepted.source = Some(want_addr);
        }
    }
    // The child of `sctp_copy_sock` keeps the address of the listener.
    if matches!(kind, AltKind::Mptcp | AltKind::Dccp) {
        accepted.place.addr = want_addr;
    }
    g.insert(accepted_id, accepted);
    if let Some(ep) = g.get_mut(&listener_id) {
        ep.pending.push_back(accepted_id);
    }
    Ok(())
}

/// Where what is sent to `addr` arrives: that for the host's CID, or any, at the
/// local listeners.
fn looped_back(kind: AltKind, addr: AltAddr) -> AltAddr {
    match addr {
        AltAddr::Short(2 | 0xffff_ffff) if kind.is_vsock() => AltAddr::Short(1),
        addr => addr,
    }
}

/// Accept a pending connection; EAGAIN when none.
pub fn alt_accept(id: u32) -> Result<u32, i32> {
    let mut g = ENDPOINTS.lock();
    let ep = g.get_mut(&id).ok_or(EINVAL)?;
    ep.pending.pop_front().ok_or(EAGAIN)
}

/// Send stream bytes / one message to the connected peer. Returns how much
/// was queued, less than all of `data` when a stream has no more room; EAGAIN
/// when it has none.
pub fn alt_send(id: u32, data: &[u8]) -> Result<usize, i32> {
    let (kind, sndbuf) = kind_and_sndbuf(id).ok_or(EINVAL)?;
    let message = if kind.is_stream() {
        None
    } else {
        Some(message_to_queue(kind, data, sndbuf)?)
    };
    let mut g = ENDPOINTS.lock();
    let me = g.get(&id).ok_or(EINVAL)?;
    // SCTP/DCCP data carries the association verification tag /
    // service code; a zero tag means no association was set up.
    if matches!(kind, AltKind::Sctp | AltKind::Dccp) && me.tag == 0 {
        return Err(ENOTCONN);
    }
    if me.shutdown_wr {
        return Err(EPIPE);
    }
    let peer = me.peer.ok_or(ENOTCONN)?;
    let Some(dest) = g.get(&peer) else {
        // `vsock_connectible_sendmsg`, `mptcp_sendmsg`: the peer takes no more.
        return Err(if kind.is_stream() {
            EPIPE
        } else {
            ECONNREFUSED
        });
    };
    let Some(message) = message else {
        if dest.shutdown_rd {
            return Err(EPIPE); // peer shut its receive half
        }
        if data.is_empty() {
            return Ok(0);
        }
        let capacity = me.stream_capacity(dest);
        let room = capacity.saturating_sub(dest.rx_stream.len());
        let whole = kind == AltKind::VsockSeqpacket;
        if whole && data.len() > capacity {
            return Err(EMSGSIZE); // `virtio_transport_seqpacket_enqueue`
        }
        if room == 0 {
            return Err(EAGAIN);
        }
        // A message is not divided, so the last one may go over the limit.
        let n = if whole {
            data.len()
        } else {
            data.len().min(room)
        };
        if let Some(ep) = g.get_mut(&peer) {
            ep.rx_stream.try_reserve(n).map_err(|_| ENOMEM)?;
            if whole {
                ep.rx_lens.push_back(n as u32);
            }
            ep.rx_stream.extend(&data[..n]);
        }
        return Ok(n);
    };
    queue_message(&mut g, id, peer, message)?;
    Ok(data.len())
}

/// Send a datagram to the (addr, port) peer of `net_ns_id`, a local
/// address there. An unbound endpoint is given one of `ports`.
pub fn alt_sendto(
    id: u32,
    net_ns_id: u64,
    addr: impl Into<AltAddr>,
    port: u32,
    data: &[u8],
    ports: &LocalPorts,
) -> Result<usize, i32> {
    let (kind, sndbuf) = kind_and_sndbuf(id).ok_or(EINVAL)?;
    let message = message_to_queue(kind, data, sndbuf)?;
    let mut g = ENDPOINTS.lock();
    let want_addr = looped_back(kind, addr.into());
    let peer = g
        .values()
        .find(|e| e.id != id && e.is_bound_to(kind, net_ns_id, want_addr, port))
        .map(|e| e.id)
        .ok_or(ECONNREFUSED)?;
    // So that the receiver can reply (`vsock_dgram_sendmsg`, `inet_autobind`).
    autobind(&mut g, id, net_ns_id, want_addr, ports).ok_or(if kind.is_vsock() {
        EADDRNOTAVAIL
    } else {
        EAGAIN
    })?;
    queue_message(&mut g, id, peer, message)?;
    Ok(data.len())
}

/// What one receive got.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Received {
    pub copied: usize,
    /// The length of the message, more than `copied` when it was cut.
    pub full_len: usize,
    /// (addr, port) of the sender of a message.
    pub source: (AltAddr, u32),
    /// The endpoints whose sends have room again.
    pub senders: Vec<u32>,
}

/// Receive stream bytes / one message, reporting the full message
/// length (for `MSG_TRUNC`) and the source (addr, port) a datagram
/// arrived from. `peek` leaves the data queued (`MSG_PEEK`).
/// EAGAIN when empty, 0 on peer shutdown with nothing queued.
pub fn alt_recv_from(id: u32, buf: &mut [u8], peek: bool) -> Result<Received, i32> {
    let mut g = ENDPOINTS.lock();
    let ep = g.get_mut(&id).ok_or(EINVAL)?;
    match ep.kind {
        AltKind::VsockStream | AltKind::VsockSeqpacket | AltKind::Mptcp => {
            if ep.rx_stream.is_empty() {
                return if ep.shutdown_rd || ep.peer.is_none() {
                    Ok(Received::default())
                } else {
                    Err(EAGAIN)
                };
            }
            // A receive ends with the message, whose rest is dropped.
            let message = ep.rx_lens.front().map(|len| *len as usize);
            let n = buf.len().min(message.unwrap_or(ep.rx_stream.len()));
            let (front, back) = ep.rx_stream.as_slices();
            let in_front = n.min(front.len());
            buf[..in_front].copy_from_slice(&front[..in_front]);
            buf[in_front..n].copy_from_slice(&back[..n - in_front]);
            if !peek {
                ep.rx_stream.drain(..message.unwrap_or(n));
                ep.rx_lens.pop_front();
            }
            Ok(Received {
                copied: n,
                full_len: message.unwrap_or(n),
                senders: ep.peer.filter(|_| !peek).into_iter().collect(),
                ..Received::default()
            })
        }
        _ => {
            let Some((&msg, message)) = ep.rx_msgs.first_key_value() else {
                return if ep.shutdown_rd {
                    Ok(Received::default())
                } else {
                    Err(EAGAIN)
                };
            };
            let (full_len, truesize) = (message.data.len(), message.truesize());
            let charged_to = message.charged_to;
            let n = buf.len().min(full_len);
            buf[..n].copy_from_slice(&message.data[..n]);
            let mut received = Received {
                copied: n,
                full_len,
                source: message.source,
                senders: Vec::new(),
            };
            if !peek {
                ep.rx_msgs.remove(&msg);
                if let Some(sender) = charged_to {
                    received.senders = uncharge(&mut g, id, &[(sender, msg, truesize)]);
                } else {
                    ep.rmem = ep.rmem.saturating_sub(truesize);
                }
                received.senders.extend(fill_receive_buffer(&mut g, id));
            }
            Ok(received)
        }
    }
}

/// Receive stream bytes / one message; EAGAIN when empty, 0 on
/// peer shutdown with nothing queued.
pub fn alt_recv(id: u32, buf: &mut [u8]) -> Result<usize, i32> {
    alt_recv_from(id, buf, false).map(|received| received.copied)
}

/// Dissolve a datagram association (`connect(AF_UNSPEC)`).
pub fn alt_disconnect(id: u32) -> Result<(), i32> {
    let mut g = ENDPOINTS.lock();
    let ep = g.get_mut(&id).ok_or(EINVAL)?;
    ep.peer = None;
    ep.peer_name = None;
    Ok(())
}

/// Shutdown read/write halves; peer sees EOF after draining.
pub fn alt_shutdown(id: u32, how: u32) -> Result<(), i32> {
    let mut g = ENDPOINTS.lock();
    let ep = g.get_mut(&id).ok_or(EINVAL)?;
    if how == 0 || how == 2 {
        ep.shutdown_rd = true;
    }
    if how == 1 || how == 2 {
        ep.shutdown_wr = true;
    }
    // A datagram socket has others that send to it.
    if (how == 1 || how == 2) && ep.kind != AltKind::VsockDgram {
        if let Some(peer) = ep.peer {
            if let Some(ep) = g.get_mut(&peer) {
                ep.shutdown_rd = true;
            }
        }
    }
    Ok(())
}

/// Close and remove an endpoint; peer is disconnected. Returns the
/// endpoints for which that is an event: the peer, and whoever sent to
/// this endpoint or to a connection that it never accepted.
pub fn alt_close(id: u32) -> Vec<u32> {
    let mut g = ENDPOINTS.lock();
    let Some(mut closed) = g.remove(&id) else {
        return Vec::new();
    };
    // Connections that were not accepted go with their listener.
    let mut pending = core::mem::take(&mut closed.pending);
    let mut gone = BTreeMap::from([(id, closed)]);
    while let Some(accepted) = pending.pop_front() {
        if let Some(ep) = g.remove(&accepted) {
            gone.insert(accepted, ep);
        }
    }
    let mut told = BTreeSet::new();
    for (id, ep) in &gone {
        // Messages that nobody will receive leave the send buffers they are in.
        let unread: TcbChunks<_> = ep
            .rx_msgs
            .iter()
            .filter_map(|(msg, m)| Some((m.charged_to?, *msg, m.truesize())))
            .collect();
        told.extend(uncharge(&mut g, *id, &unread));
        // Those that others will receive leave this one. The peer of a
        // connection gets all of them.
        for ((dest, msg), _) in ep.in_flight.iter() {
            if let Some(dest) = g.get_mut(dest).filter(|dest| dest.peer != Some(*id)) {
                dest.adopt(*msg);
            }
        }
    }
    for ep in g.values_mut() {
        if ep.peer.is_some_and(|peer| gone.contains_key(&peer)) {
            // The peer sees the end of what it receives.
            ep.shutdown_rd |= ep.kind != AltKind::VsockDgram;
            told.insert(ep.id);
        }
    }
    // What `gone` holds is freed without the lock.
    drop(g);
    told.into_iter().collect()
}

/// Readable for poll.
pub fn alt_readable(id: u32) -> bool {
    ENDPOINTS.lock().get(&id).is_some_and(|e| {
        !e.rx_stream.is_empty()
            || !e.rx_msgs.is_empty()
            || !e.pending.is_empty()
            || (e.shutdown_rd && e.peer.is_some())
    })
}

/// MPTCP: add a subflow (MP_JOIN) to a connection.
pub fn mptcp_add_subflow(id: u32) -> Result<u32, i32> {
    let mut g = ENDPOINTS.lock();
    let ep = g.get_mut(&id).ok_or(EINVAL)?;
    if ep.kind != AltKind::Mptcp {
        return Err(EINVAL);
    }
    ep.subflows = ep.subflows.saturating_add(1);
    Ok(ep.subflows)
}

fn kind_and_sndbuf(id: u32) -> Option<(AltKind, usize)> {
    let g = ENDPOINTS.lock();
    let ep = g.get(&id)?;
    Some((ep.kind, ep.sndbuf))
}

/// `SO_SNDBUF` and `SO_RCVBUF` of the endpoint's socket. Returns the senders
/// that have room again.
pub fn alt_set_buffers(id: u32, sndbuf: usize, rcvbuf: usize) -> Vec<u32> {
    let mut g = ENDPOINTS.lock();
    if let Some(ep) = g.get_mut(&id) {
        ep.sndbuf = sndbuf;
        ep.rcvbuf = rcvbuf;
    }
    fill_receive_buffer(&mut g, id)
}

/// The `SO_VM_SOCKETS_*` options of an AF_VSOCK endpoint.
pub fn vsock_options(id: u32) -> Option<VsockOptions> {
    let g = ENDPOINTS.lock();
    g.get(&id).map(|e| e.vsock)
}

/// Change the `SO_VM_SOCKETS_*` options of an AF_VSOCK endpoint.
pub fn set_vsock_options(id: u32, change: impl FnOnce(&mut VsockOptions)) {
    if let Some(ep) = ENDPOINTS.lock().get_mut(&id) {
        change(&mut ep.vsock);
    }
}

/// SCTP verification tag / DCCP service code of an endpoint
/// (reported through association status queries).
pub fn alt_tag(id: u32) -> Option<u32> {
    ENDPOINTS.lock().get(&id).map(|e| e.tag)
}

/// Local (addr, port) of an endpoint.
pub fn alt_local(id: u32) -> Option<(AltAddr, u32)> {
    let g = ENDPOINTS.lock();
    g.get(&id).map(|e| (e.place.addr, e.port))
}

/// A snapshot of one endpoint for the socket layer's getname/poll
/// and state checks.
#[derive(Clone, Copy, Debug)]
pub struct AltInfo {
    pub kind: AltKind,
    pub addr: AltAddr,
    pub port: u32,
    pub bound: bool,
    pub listening: bool,
    /// Pending (unaccepted) connections on a listener.
    pub pending: usize,
    /// The connected peer's (addr, port), when associated.
    pub peer: Option<(AltAddr, u32)>,
    pub shutdown_rd: bool,
    pub shutdown_wr: bool,
    /// Queued stream bytes / messages.
    pub queued: usize,
    /// Whether a send does not wait for room.
    pub has_room: bool,
}

/// Snapshot endpoint `id`, or `None` once it has been closed.
pub fn alt_info(id: u32) -> Option<AltInfo> {
    let g = ENDPOINTS.lock();
    let ep = g.get(&id)?;
    let peer = ep.peer.map(|pid| {
        ep.peer_name
            .or_else(|| g.get(&pid).map(|p| (p.place.addr, p.port)))
            // The peer endpoint is gone (closed): its name is no
            // longer known, but the association still reports EOF.
            .unwrap_or_default()
    });
    Some(AltInfo {
        kind: ep.kind,
        addr: ep.place.addr,
        port: ep.port,
        bound: ep.bound,
        listening: ep.listening,
        pending: ep.pending.len(),
        peer,
        shutdown_rd: ep.shutdown_rd,
        shutdown_wr: ep.shutdown_wr,
        queued: ep.rx_stream.len() + ep.rx_msgs.len(),
        has_room: has_room(&g, ep),
    })
}

/// The connected peer endpoint id of `id`, when associated.
pub fn alt_peer_id(id: u32) -> Option<u32> {
    ENDPOINTS.lock().get(&id).and_then(|e| e.peer)
}

/// The bound endpoint of `kind` owning (addr, port) of `net_ns_id` — the listener
/// a connect just queued on, or the datagram peer a sendto just
/// delivered to — so the socket layer can wake it. Vsock host/local
/// CID spellings resolve as they do in connect/sendto.
pub fn alt_lookup(
    kind: AltKind,
    net_ns_id: u64,
    addr: impl Into<AltAddr>,
    port: u32,
) -> Option<u32> {
    let want_addr = looped_back(kind, addr.into());
    ENDPOINTS
        .lock()
        .values()
        .find(|e| e.is_bound_to(kind, net_ns_id, want_addr, port))
        .map(|e| e.id)
}

#[cfg(any(test, feature = "kernel-test"))]
mod kernel_smoke {
    use super::*;
    use narf_kernel_test::{kernel_test_in, TestResult};

    fn smoke_alt_proto() -> TestResult {
        let ports = LocalPorts::of(0, 0);
        // Vsock stream loopback.
        let listener = alt_create(AltKind::VsockStream);
        if alt_bind(listener, 0, 1, 5201, &ports).is_err() || alt_listen(listener, 4).is_err() {
            return TestResult::Fail("vsock bind/listen");
        }
        let client = alt_create(AltKind::VsockStream);
        if alt_connect(client, 0, 2, 5201, &ports).is_err() {
            return TestResult::Fail("vsock connect to host CID");
        }
        let Ok(server) = alt_accept(listener) else {
            return TestResult::Fail("vsock accept");
        };
        if alt_send(client, b"ping").is_err() {
            return TestResult::Fail("vsock send");
        }
        let mut buf = [0u8; 8];
        if alt_recv(server, &mut buf) != Ok(4) || &buf[..4] != b"ping" {
            return TestResult::Fail("vsock recv");
        }
        // SCTP message boundaries.
        let sctp_l = alt_create(AltKind::Sctp);
        let _ = alt_bind(sctp_l, 0, 0x7f00_0001, 5000, &ports);
        let _ = alt_listen(sctp_l, 4);
        let sctp_c = alt_create(AltKind::Sctp);
        if alt_connect(sctp_c, 0, 0x7f00_0001, 5000, &ports).is_err() {
            return TestResult::Fail("sctp connect");
        }
        let Ok(sctp_s) = alt_accept(sctp_l) else {
            return TestResult::Fail("sctp accept");
        };
        let _ = alt_send(sctp_c, b"one");
        let _ = alt_send(sctp_c, b"two!");
        if alt_recv(sctp_s, &mut buf) != Ok(3) || alt_recv(sctp_s, &mut buf) != Ok(4) {
            return TestResult::Fail("sctp message boundaries");
        }
        for id in [listener, client, server, sctp_l, sctp_c, sctp_s] {
            alt_close(id);
        }
        // Vsock datagrams: sendto autobinds the sender and recvfrom
        // names it; MSG_PEEK leaves the message queued; a second
        // bind is EINVAL; connect(AF_UNSPEC) dissolves the peer.
        let dg_a = alt_create(AltKind::VsockDgram);
        let dg_b = alt_create(AltKind::VsockDgram);
        if alt_bind(dg_b, 0, 1, 5202, &ports).is_err()
            || alt_bind(dg_b, 0, 1, 5203, &ports) != Err(EINVAL)
        {
            return TestResult::Fail("vsock dgram bind / double bind");
        }
        if alt_sendto(dg_a, 0, 2, 5202, b"dg!", &ports).is_err() {
            return TestResult::Fail("vsock dgram sendto host CID");
        }
        let Ok(peeked) = alt_recv_from(dg_b, &mut buf, true) else {
            return TestResult::Fail("vsock dgram peek");
        };
        if (peeked.copied, peeked.full_len) != (3, 3)
            || peeked.source.1 == 0
            || alt_recv(dg_b, &mut buf) != Ok(3)
        {
            return TestResult::Fail("vsock dgram peek/source");
        }
        if alt_connect(dg_a, 0, 1, 5202, &ports).is_err()
            || alt_info(dg_a).and_then(|i| i.peer).is_none()
            || alt_disconnect(dg_a).is_err()
            || alt_info(dg_a).and_then(|i| i.peer).is_some()
        {
            return TestResult::Fail("vsock dgram connect/disconnect");
        }
        alt_close(dg_a);
        alt_close(dg_b);
        TestResult::Pass
    }
    kernel_test_in!("net/alt-proto", smoke_alt_proto);

    /// The messages of senders that closed fill the receive buffer and no more;
    /// a connection keeps what its peer sent before it closed.
    fn smoke_alt_messages_of_closed_senders() -> TestResult {
        const PORT: u32 = 5211;
        let ports = LocalPorts::of(0, 0);
        let message = [0x5au8; 1000];
        let mut buf = [0u8; 1000];
        let receiver = alt_create(AltKind::Sctp);
        if alt_bind(receiver, 0, 0x7f00_0001, PORT, &ports).is_err()
            || alt_listen(receiver, 4).is_err()
        {
            return TestResult::Fail("sctp bind/listen");
        }
        /// Send until one fails: how many went, and the errno.
        fn fill(mut send: impl FnMut() -> Result<usize, i32>) -> (usize, i32) {
            for sent in 0..10_000 {
                if let Err(errno) = send() {
                    return (sent, errno);
                }
            }
            (10_000, 0)
        }
        for _ in 0..20 {
            let sender = alt_create(AltKind::Sctp);
            let (sent, errno) = fill(|| alt_sendto(sender, 0, 0x7f00_0001, PORT, &message, &ports));
            alt_close(sender);
            if sent == 0 || errno != EAGAIN {
                return TestResult::Fail("a sender did not fill its buffer");
            }
        }
        let mut waiting = 0;
        while alt_recv(receiver, &mut buf) == Ok(1000) {
            waiting += 1000 + SKB_OVERHEAD;
        }
        if waiting == 0 || waiting >= DEFAULT_BUFFER + 1000 + SKB_OVERHEAD {
            return TestResult::Fail("closed senders are not limited by the receive buffer");
        }

        let client = alt_create(AltKind::Sctp);
        if alt_connect(client, 0, 0x7f00_0001, PORT, &ports).is_err() {
            return TestResult::Fail("sctp connect");
        }
        let Ok(server) = alt_accept(receiver) else {
            return TestResult::Fail("sctp accept");
        };
        let (sent, _) = fill(|| alt_send(client, &message));
        alt_close(client);
        let mut received = 0;
        while alt_recv(server, &mut buf) == Ok(1000) {
            received += 1;
        }
        alt_close(server);
        alt_close(receiver);
        if received != sent {
            return TestResult::Fail("a connection lost what its peer sent before it closed");
        }
        TestResult::Pass
    }
    kernel_test_in!("net/alt-proto", smoke_alt_messages_of_closed_senders);

    /// A port that the program does not choose is one that nobody has, and a
    /// listener takes one connection more than its backlog.
    fn smoke_alt_automatic_port_and_backlog() -> TestResult {
        const PORT: u32 = 5221;
        let holder = alt_create(AltKind::VsockStream);
        let other = alt_create(AltKind::VsockSeqpacket);
        let ports = LocalPorts::of(0, 0);
        if alt_bind(holder, 0, 1, PORT, &ports).is_err() {
            return TestResult::Fail("vsock bind");
        }
        // The search comes to the holder's port first.
        let next = VSOCK_PORT.swap(PORT, Ordering::Relaxed);
        let chosen = alt_bind(other, 0, 1, 0, &ports);
        VSOCK_PORT.store(next, Ordering::Relaxed);
        if chosen.is_err() || chosen == Ok(PORT) {
            return TestResult::Fail("an automatic port that another socket has");
        }
        let _ = alt_listen(holder, 0);
        let clients = [(); 2].map(|()| alt_create(AltKind::VsockStream));
        let first = alt_connect(clients[0], 0, 1, PORT, &ports);
        let second = alt_connect(clients[1], 0, 1, PORT, &ports);
        let kind = alt_connect(other, 0, 1, PORT, &ports);
        for id in [holder, other, clients[0], clients[1]] {
            alt_close(id);
        }
        if first != Ok(()) || second != Err(ECONNRESET) {
            return TestResult::Fail("a backlog of 0 does not take one connection");
        }
        if kind != Err(ECONNRESET) {
            return TestResult::Fail("SOCK_SEQPACKET connected to a stream listener");
        }
        TestResult::Pass
    }
    kernel_test_in!("net/alt-proto", smoke_alt_automatic_port_and_backlog);

    /// Endpoints of the IP protocols are given ports of the range, each its
    /// own; vsock ones ports above the reserved ones.
    fn smoke_alt_proto_picks_ports_of_the_range() -> TestResult {
        let ports = LocalPorts::of(0, 40000 | (40003 << 16));
        for kind in [AltKind::Sctp, AltKind::Dccp, AltKind::Mptcp] {
            let mut ids = Vec::new();
            let mut given = Vec::new();
            for _ in 0..5 {
                let id = alt_create(kind);
                ids.push(id);
                given.push(alt_bind(id, 0, 0x7f00_0001, 0, &ports));
            }
            for id in ids {
                alt_close(id);
            }
            if given.pop() != Some(Err(EADDRINUSE)) {
                return TestResult::Fail("a fifth endpoint was given one of four ports");
            }
            given.sort_unstable();
            if given != [Ok(40000), Ok(40001), Ok(40002), Ok(40003)] {
                return TestResult::Fail("the endpoints did not get the ports of the range");
            }
        }
        let ids = [AltKind::VsockStream; 2].map(alt_create);
        let given = ids.map(|id| alt_bind(id, 0, 1, 0, &ports));
        for id in ids {
            alt_close(id);
        }
        let [Ok(first), Ok(second)] = given else {
            return TestResult::Fail("a vsock endpoint was given no port");
        };
        if first.min(second) <= VSOCK_LAST_RESERVED_PORT || first == second {
            return TestResult::Fail("vsock endpoints were not given free ports of their own");
        }
        TestResult::Pass
    }
    kernel_test_in!("net/alt-proto", smoke_alt_proto_picks_ports_of_the_range);
}
