// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Related Linux source: net/ipv4/tcp_ipv4.c (tcp_v4_connect),
// net/ipv6/tcp_ipv6.c (tcp_v6_connect, tcp_v6_mapped_child).
// Linux kernel credits: see LICENSES.md.

//! connect(2) of TCP sockets. The family of a socket and that of the connection
//! are two things: an AF_INET6 socket opens an IPv4 connection to a v4-mapped
//! address, and its listener on `::` accepts one. The ends of a connection are
//! a [`SocketAddr`] here, of the family of its packets, and each socket has them
//! in its own family.

use core::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use narf_lib::tcb_arena::TcbArc;

use narf_net::tcp::within_host;
use narf_net::tcp_stack::{self, ConnectOptions};

use super::inet_listen::{listener4, listener6, Arriving};
use super::*;

/// An address as an AF_INET6 socket has it (`sk_v6_rcv_saddr`, `sk_v6_daddr`).
fn inet6_name(ip: IpAddr) -> [u8; 16] {
    match ip {
        IpAddr::V4(ip) => ip.to_ipv6_mapped().octets(),
        IpAddr::V6(ip) => ip.octets(),
    }
}

/// An address as an AF_INET socket has it, whose connections are IPv4 ones.
fn inet_name(ip: IpAddr) -> u32 {
    match ip {
        IpAddr::V4(ip) => ip.into(),
        IpAddr::V6(_) => 0,
    }
}

impl From<IpAddr> for TcpAddr {
    fn from(ip: IpAddr) -> Self {
        match ip {
            IpAddr::V4(ip) => Self::V4(ip.into()),
            IpAddr::V6(ip) => Self::V6(ip.octets()),
        }
    }
}

impl SocketFile {
    /// This socket's state when `tcb_id` is its connection to `peer`.
    pub(super) fn wired_to(&self, tcb_id: u32, peer: SocketAddr) -> SocketState {
        if self.domain == AF_INET6 {
            SocketState::Inet6Wired {
                tcb_id,
                peer_addr: inet6_name(peer.ip()),
                peer_port: peer.port(),
            }
        } else {
            SocketState::InetWired {
                tcb_id,
                peer_addr: inet_name(peer.ip()),
                peer_port: peer.port(),
            }
        }
    }

    /// This socket's state when it is the end `local` of a connection within the
    /// host to `peer`, which writes to the ring `tx` and reads `rx`.
    pub(super) fn joined_to(
        &self,
        tx: Arc<RingBuf>,
        rx: Arc<RingBuf>,
        local: SocketAddr,
        peer: SocketAddr,
    ) -> SocketState {
        if self.domain == AF_INET6 {
            SocketState::Inet6Connected {
                tx,
                rx,
                peer_addr: inet6_name(peer.ip()),
                peer_port: peer.port(),
                local_addr: inet6_name(local.ip()),
                local_port: local.port(),
            }
        } else {
            SocketState::InetConnected {
                tx,
                rx,
                peer_addr: inet_name(peer.ip()),
                peer_port: peer.port(),
                local_addr: inet_name(local.ip()),
                local_port: local.port(),
            }
        }
    }

    /// What bind(2) gave this socket, which is to connect: an address of the
    /// family that it can connect from, and a port, 0 for none yet.
    fn tcp_bound_name(&self) -> Option<SocketAddr> {
        match &*self.state.lock() {
            SocketState::InetListener {
                addr,
                port,
                listening: false,
                ..
            } => Some((Ipv4Addr::from(*addr), *port).into()),
            SocketState::Inet6Listener {
                addr,
                port,
                listening: false,
                ..
            } => Some((Ipv6Addr::from(*addr).to_canonical(), *port).into()),
            _ => None,
        }
    }

    /// The local name a loopback connect to `to` gets — `tcp_v4_connect`,
    /// `tcp_v6_connect`: a specific bound address and a bound port are kept;
    /// otherwise the route's preferred source (127.0.0.1 for 127/8, the address
    /// itself for any other local one) and a fresh ephemeral port
    /// (`inet_hash_connect`, EADDRNOTAVAIL when the range is exhausted, or
    /// when a connection in TIME-WAIT keeps a bound one). The
    /// flag says a port was claimed here, for the caller to give back if the
    /// connect then fails.
    fn tcp_loopback_source(
        self: &TcbArc<Self>,
        to: SocketAddr,
    ) -> Result<(SocketAddr, bool), SockError> {
        let bound = self.tcp_bound_name();
        let route_src = match to.ip() {
            IpAddr::V4(ip) if ip.is_loopback() => IpAddr::V4(Ipv4Addr::LOCALHOST),
            ip => ip,
        };
        let src = bound
            .map(|name| name.ip())
            .filter(|ip| !ip.is_unspecified())
            .unwrap_or(route_src);
        let port = bound.map_or(0, |name| name.port());
        let (ns, oif) = (self.net_ns_id(), self.options.lock().bindtodevice_index);
        if port != 0 {
            let from = SocketAddr::new(src, port);
            return match within_host::take_flow(ns, from, to, oif, false) {
                true => Ok((from, false)),
                false => Err(SockError::AddrNotAvail),
            };
        }
        let peer = (to.ip().into(), to.port());
        let port = self
            .tcp_claim_port(src.into(), 0, Some(peer))
            .map_err(|_| SockError::AddrNotAvail)?;
        let from = SocketAddr::new(src, port);
        if !within_host::take_flow(ns, from, to, oif, true) {
            // Another connection has taken it since.
            self.tcp_unclaim_port(port);
            return Err(SockError::AddrNotAvail);
        }
        Ok((from, true))
    }

    /// `tcp_v4_connect`, for an AF_INET6 socket to a v4-mapped address
    /// (`tcp_v6_connect` with `ipv6_mapped`).
    pub(super) fn tcp_connect4(self: &TcbArc<Self>, ip: u32, port: u16) -> SocketOpResult {
        // `ip_route_connect` turns INADDR_ANY into loopback.
        let ip = if ip == 0 { INADDR_LOOPBACK } else { ip };
        let ns = self.net_ns_id();
        let to = SocketAddr::from((Ipv4Addr::from(ip), port));
        // Look up an in-process listener only when `ip` is local to this
        // namespace (127.0.0.0/8, or an assigned interface address). Otherwise
        // a wildcard 0.0.0.0 listener (e.g. local sshd on :22) would hijack
        // outbound remote connections instead of letting them route through the
        // TCP stack.
        if narf_net::iface::is_local_addr_in(ns, ip.to_be_bytes()) {
            let dev = match self.options.lock().bindtodevice_index {
                0 => sockopt::LOOPBACK_IFINDEX,
                dev => dev,
            };
            // The port comes first (`inet_hash_connect`): the listener may go by
            // both ends of the connection.
            let (from, claimed) = match self.tcp_loopback_source(to) {
                Ok(source) => source,
                Err(e) => return SocketOpResult::Err(e),
            };
            let conn = Arriving { ns, dev, from, to };
            if let Some(listener) = listener4(ip, &conn) {
                return self.tcp_join(&listener, conn, claimed);
            }
            if claimed {
                self.tcp_unclaim_port(from.port());
            }
        }
        // No in-process listener: the kernel TCP-over-NIC path, but for the
        // loopback addresses, which nobody else has.
        if ip >> 24 == 127 {
            return self.tcp_refused(to);
        }
        // `tcp_v4_connect`: a bound socket keeps its address and port
        // (`inet_saddr`, `inet_num`).
        let bound = self.tcp_bound_name();
        let local_addr = match bound.map(|name| name.ip()) {
            Some(IpAddr::V4(ip)) if !ip.is_unspecified() => Some(ip.octets()),
            _ => None,
        };
        let options = ConnectOptions {
            local_addr,
            ..self.tcp_connect_options(bound)
        };
        self.forget_error();
        // This sends the SYN and returns; the handshake is waited for (or not)
        // by the caller.
        match tcp_stack::connect_start_in(ns, ip.to_be_bytes(), port, options) {
            Ok(tcb_id) => self.inet_connect_begun(tcb_id, self.wired_to(tcb_id, to)),
            // ENETUNREACH / EHOSTUNREACH / ECONNREFUSED / ETIMEDOUT /
            // ICMP-derived, as Linux reports.
            Err(e) => SocketOpResult::Err(SockError::from_stack(e)),
        }
    }

    /// `tcp_v6_connect`.
    pub(super) fn tcp_connect6(
        self: &TcbArc<Self>,
        ip: [u8; 16],
        port: u16,
        scope_id: u32,
    ) -> SocketOpResult {
        let bound = self.tcp_bound_name();
        let bound_to_ipv4 = bound.is_some_and(|name| name.is_ipv4());
        // An unspecified destination means loopback, that of IPv4 for a socket
        // bound to a v4-mapped address.
        let ip = if ip != [0; 16] {
            ip
        } else if bound_to_ipv4 {
            Ipv4Addr::LOCALHOST.to_ipv6_mapped().octets()
        } else {
            IN6ADDR_LOOPBACK
        };
        let oif = match self.inet6_connect_device(&ip, scope_id) {
            Ok(oif) => oif,
            Err(e) => return SocketOpResult::Err(e),
        };
        if let Some(v4) = inet6_dgram::mapped_v4(&ip) {
            return self.tcp_connect4(u32::from_be_bytes(v4), port);
        }
        let ns = self.net_ns_id();
        let to = SocketAddr::from((ip, port));
        // `fl6_update_dst`: with a routing header the first node is what it is routed to.
        let headers = self.options.lock().ext.ipv6_headers.clone();
        let first_hop = headers
            .as_ref()
            .map_or(ip, |headers| headers.first_hop(&ip));
        // As for IPv4, only a connection to an address of this host looks for a
        // listener here, so that a wildcard `[::]` one never takes a connection
        // to a remote destination.
        if let Some(dev) = self.inet6_local_device(&first_hop, oif) {
            // `ip6_dst_lookup_tail`: an IPv4 source reaches no IPv6 address.
            if bound_to_ipv4 {
                return SocketOpResult::Err(SockError::AfNoSupport);
            }
            if first_hop != ip && self.inet6_local_device(&ip, oif).is_none() {
                return self.tcp_connect_past_lo(to, first_hop);
            }
            // As for IPv4.
            let (from, claimed) = match self.tcp_loopback_source(to) {
                Ok(source) => source,
                Err(e) => return SocketOpResult::Err(e),
            };
            let conn = Arriving { ns, dev, from, to };
            if let Some(listener) = listener6(ip, &conn) {
                return self.tcp_join(&listener, conn, claimed);
            }
            if claimed {
                self.tcp_unclaim_port(from.port());
            }
            return self.tcp_refused(to);
        }
        // To another host: the SYN goes from the socket's bound address and
        // port, by the routes of the device `oif` it is bound to.
        let route_by = self.route_by6(&self.options.lock());
        let options = ConnectOptions {
            local_addr6: bound.map(|name| inet6_name(name.ip())),
            oif,
            route_by,
            ..self.tcp_connect_options(bound)
        };
        self.forget_error();
        match tcp_stack::connect6_start_with(ns, ip, port, options, headers.as_deref()) {
            Ok(tcb_id) => self.inet_connect_begun(tcb_id, self.wired_to(tcb_id, to)),
            Err(e) => SocketOpResult::Err(SockError::from_stack(e)),
        }
    }

    /// `ipv6_rthdr_rcv`: a connect to `to` whose routing header names `first_hop`, an
    /// address of this host, first. This host does not send on what came through `lo`, so
    /// that nobody hears the SYN.
    fn tcp_connect_past_lo(
        self: &TcbArc<Self>,
        to: SocketAddr,
        first_hop: [u8; 16],
    ) -> SocketOpResult {
        self.forget_error();
        let through = SocketAddr::from((first_hop, to.port()));
        let (from, claimed) = match self.tcp_loopback_source(through) {
            Ok(source) => source,
            Err(e) => return SocketOpResult::Err(e),
        };
        let options = self.tcp_unheard_options();
        let begun = match tcp_stack::connect_unheard_in(self.net_ns_id(), from, to, options) {
            Ok(tcb_id) => self.inet_connect_begun(tcb_id, self.wired_to(tcb_id, to)),
            Err(e) => SocketOpResult::Err(SockError::from_stack(e)),
        };
        if claimed {
            // The connection has it now, if there is one.
            self.tcp_unclaim_port(from.port());
        }
        begun
    }

    /// What the connection of this socket, which is `bound`, is opened by.
    fn tcp_connect_options(&self, bound: Option<SocketAddr>) -> ConnectOptions {
        const SOCK_RCVBUF_LOCK: i32 = 2;
        let port_sharing = self.tcp_port_sharing();
        let o = self.options.lock();
        ConnectOptions {
            syn_retries: o.tcp_syncnt as u8,
            local_port: bound.map_or(0, |name| name.port()),
            port_range: o.ext.ip_local_port_range,
            oif: o.bindtodevice_index,
            priority: o.ext.priority,
            route_by: self.route_by(&o),
            srcprefs6: o.ext.ipv6_srcprefs,
            ip: o.ip_fields(),
            port_sharing,
            inet6: self.domain == AF_INET6,
            v6only: o.ipv6_v6only,
            window_clamp: o.tcp_window_clamp,
            rcvbuf: (o.ext.buf_lock & SOCK_RCVBUF_LOCK != 0).then_some(o.rcvbuf),
            ..Default::default()
        }
    }

    /// The answer to a connect to `to`, an address of this host, where nothing
    /// listens: a reset, if the netfilter hooks let it.
    fn tcp_refused(self: &TcbArc<Self>, to: SocketAddr) -> SocketOpResult {
        self.forget_error();
        let has_headers = to.is_ipv6() && self.options.lock().sticky_headers_len() != 0;
        if has_headers || tcp_stack::loopback_is_hooked(self.net_ns_id(), to.ip()) {
            let (from, claimed) = match self.tcp_loopback_source(to) {
                Ok(source) => source,
                Err(e) => return SocketOpResult::Err(e),
            };
            let unheard = self.inet_connect_hooks(from, to, None);
            if claimed {
                self.tcp_unclaim_port(from.port());
            }
            if let Some(result) = unheard {
                return result;
            }
        }
        within_host::refused(self.net_ns_id());
        SocketOpResult::Err(SockError::ConnectionRefused)
    }

    /// Connect this socket to `listener`, which takes the connection `conn` of
    /// this host, by two rings. The end that it will accept is a socket of its own
    /// family (`tcp_v6_mapped_child`). `claimed` says that the port of this end
    /// was taken for the connection, and is given back if there is none.
    fn tcp_join(
        self: &TcbArc<Self>,
        listener: &TcbArc<Self>,
        conn: Arriving,
        claimed: bool,
    ) -> SocketOpResult {
        // #1995 staging seam (kernel-test only): an armed hook runs here, after
        // the registry lookup cloned the listener `Arc` and before the
        // enqueue-time state check — the exact point where a racing last-close
        // can interleave. The hook is copied out of the lock before it is
        // called, so it never runs while the seam lock is held.
        #[cfg(feature = "kernel-test")]
        {
            let hook = if self.domain == AF_INET6 {
                *INET6_CONNECT_PRE_ENQUEUE_HOOK.lock()
            } else {
                *INET_CONNECT_PRE_ENQUEUE_HOOK.lock()
            };
            if let Some(hook) = hook {
                hook(listener);
            }
        }
        self.forget_error();
        let Arriving { from, to, .. } = conn;
        let give_back = || {
            if claimed {
                self.tcp_unclaim_port(from.port());
            }
        };
        if let Some(result) = self.inet_connect_hooks(from, to, Some(listener)) {
            give_back();
            return result;
        }
        let (a_to_b, b_to_a) = match self.tcp_offer(listener, conn, false) {
            Ok(rings) => rings,
            Err(SockError::AcceptQueueFull) => return self.tcp_syn_sent(conn),
            Err(e) => {
                give_back();
                return SocketOpResult::Err(e);
            }
        };
        let mut state = self.state.lock();
        if Self::inet_stream_connectable(&state) {
            // The connection owns its local port until the socket is released
            // (`inet_put_port` from `tcp_close`); see `Drop`.
            *state = self.joined_to(a_to_b, b_to_a, from, to);
            drop(state);
            self.options_within_host();
            SocketOpResult::Ok(0)
        } else {
            drop(state);
            give_back();
            SocketOpResult::Err(SockError::AlreadyConnected)
        }
    }

    /// `tcp_conn_request`: `listener` gets the SYN of the connection `conn` of this
    /// socket, which was sent before if this socket `waited`. The ring that this end
    /// writes to and the one it reads, once the listener has the other end: the mirror
    /// image of the four-tuple of this one. `AcceptQueueFull` when it dropped the SYN.
    pub(super) fn tcp_offer(
        self: &TcbArc<Self>,
        listener: &TcbArc<Self>,
        Arriving { ns, dev, from, to }: Arriving,
        waited: bool,
    ) -> Result<(Arc<RingBuf>, Arc<RingBuf>), SockError> {
        let maxseg = [self, listener].map(|socket| socket.options.lock().tcp_maxseg);
        let ends = End::pair(ns, to.ip(), RING_CAP, maxseg);
        // `rskq_defer_accept`.
        let defers = listener.options.lock().tcp_defer_accept != 0;
        let half_open = defers.then(|| HalfOpen::new(listener, ends[1].clone()));
        let (a_to_b, b_to_a) = self.tcp_loopback_rings(ends.clone(), half_open.clone());
        let child = listener.tcp_child_within_host(self, to, dev);
        *child.state.lock() = child.joined_to(b_to_a.clone(), a_to_b.clone(), to, from);
        child.tcp_inherit_port(listener, to.ip().into(), to.port());
        child.options_within_host();
        listener.tcp_enqueue_child(child, &ends, half_open, waited)?;
        within_host::reopened(ns, from, to, dev);
        Ok((a_to_b, b_to_a))
    }

    /// The socket that this listener will accept for a connection within the
    /// host from `client` to `to` that arrives on device `dev` (`sk_clone`): it
    /// starts with the listener's options, timestamping state and device.
    fn tcp_child_within_host(&self, client: &Self, to: SocketAddr, dev: u32) -> TcbArc<Self> {
        let child =
            Self::with_protocol_in(self.domain, SOCK_STREAM, 0, self.net_ns_id(), true, None);
        child.child_uid.store(self.sk_uid(), Ordering::Release);
        child.inherit_tstamp(self);
        child.inherit_cgroup(self);
        let (syn, mark) = {
            let client = client.options.lock();
            (client.own_headers(), client.ext.mark)
        };
        let mut options = self.options.lock().of_accepted();
        // `inet_request_mark`.
        if options.ext.mark == 0 && self.tcp_sysctls().fwmark_accept.is_on() {
            options.ext.mark = mark;
        }
        let bound = core::mem::take(&mut options.bindtodevice_index) != 0;
        // `inet_csk_clone_lock`: that is of the listener's queue.
        options.tcp_defer_accept = 0;
        // `net.ipv4.tcp_reflect_tos`.
        let v6 = to.is_ipv6();
        let fields = options.ip_fields();
        let syn_tos = if v6 { syn.ip.tclass } else { syn.ip.tos };
        let fields = fields.of_child(self.net_ns_id(), v6, syn_tos);
        if !v6 {
            // `tcp_v6_mapped_child_init`.
            options.ext.ipv6_headers = None;
        }
        *child.packets_within_host.lock() = Some(pkt_options::of_accepted(
            self.net_ns_id(),
            &syn,
            &fields,
            to,
            dev,
        ));
        options.ip_tos = u32::from(fields.tos);
        options.ext.ipv6_tclass = i32::from(fields.tclass);
        *child.options.lock() = options;
        // The device of `ir_iif`, as for a connection from elsewhere.
        if bound || matches!(to.ip(), IpAddr::V6(ip) if inet6_is_link_local(&ip.octets())) {
            child.set_device_option(dev);
        }
        #[cfg(feature = "container")]
        let namespace = self.net_namespace.lock().clone();
        #[cfg(feature = "container")]
        if let Some(namespace) = namespace {
            child.set_net_namespace(namespace);
        }
        child
    }

    /// Put `child` into the accept queue of this listener, if it still listens
    /// and has room: the connection with `ends`, that of the client first, which has
    /// `waited` if it sent a SYN before. With `TCP_DEFER_ACCEPT` it is `half_open` at
    /// first.
    fn tcp_enqueue_child(
        &self,
        child: TcbArc<Self>,
        ends: &[End; 2],
        half_open: Option<Arc<HalfOpen>>,
        waited: bool,
    ) -> Result<(), SockError> {
        let mut state = self.state.lock();
        let (SocketState::InetListener {
            listening: true,
            pending,
            backlog,
            ..
        }
        | SocketState::Inet6Listener {
            listening: true,
            pending,
            backlog,
            ..
        }) = &mut *state
        else {
            drop(state);
            return Err(SockError::ConnectionRefused);
        };
        if self.sk_shutdown() & (RCV_SHUTDOWN as u8) != 0 {
            drop(state);
            return Err(SockError::ConnectionRefused);
        }
        let waiting = pending.waiting();
        let defers = half_open.is_some();
        let Some(waits) = AcceptQueue::admits(waiting, *backlog, defers, &self.tcp_sysctls())
        else {
            // The SYN is dropped.
            let overflow = waiting.established > *backlog as usize;
            drop(state);
            narf_net::tcp::backlog::dropped(self.net_ns_id(), overflow);
            return Err(SockError::AcceptQueueFull);
        };
        let [ours, theirs] = ends;
        match waited {
            true => ours.answered(),
            false => ours.opened(),
        }
        let half_open = half_open.filter(|_| waits);
        match half_open {
            Some(_) => theirs.requested(),
            None => theirs.established(),
        }
        let is_established = pending.push_back(child.clone(), half_open);
        // `/proc/net/tcp` and `sock_diag` list it from now on, as the half-open one that it
        // may be. A connect that was refused has no row.
        proc_sockets::track(&child);
        if !is_established {
            return Ok(());
        }
        // Durable accept wake; poll_readiness clears on accept.
        self.listener_readiness.set(narf_filesystem::POLL_IN, 0);
        // Linux wait-queue: fire on every event even at the same level.
        self.listener_readiness.notify(narf_filesystem::POLL_IN);
        Ok(())
    }
}
