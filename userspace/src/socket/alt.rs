// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Interface constants from include/uapi/linux/vm_sockets.h
// (GPL-2.0 WITH Linux-syscall-note): struct sockaddr_vm,
// VMADDR_CID_ANY/LOCAL/HOST, VMADDR_PORT_ANY.
// Related Linux source: net/vmw_vsock/af_vsock.c (vsock_create,
// vsock_bind, vsock_listen, vsock_connect, vsock_accept,
// vsock_shutdown, vsock_getname), net/sctp/socket.c,
// net/dccp/proto.c, net/mptcp/protocol.c (inet_create entries).
// Linux kernel credits: see LICENSES.md.

//! The alternative-protocol socket surface: `AF_VSOCK` (stream,
//! datagram and seqpacket), SCTP (`SOCK_STREAM`/`SOCK_SEQPACKET`,
//! `IPPROTO_SCTP`), DCCP (`SOCK_DGRAM`, `IPPROTO_DCCP`) and MPTCP
//! (`SOCK_STREAM`, `IPPROTO_MPTCP`) over the endpoint registry in
//! `narf_net::alt_proto` (#4092).
//!
//! The registry and the `SocketState::AltProto` state landed with
//! #4092, but nothing could reach them: `validate_socket_create`
//! answered `-EAFNOSUPPORT` for `AF_VSOCK` and `-EPROTONOSUPPORT`
//! for the SCTP/DCCP/MPTCP type/protocol pairs, and `dispatch_op`
//! had no arm for the state, so even a constructed endpoint could
//! not bind, connect or move a byte. This module is that missing
//! surface: creation validation lives in `handlers::sys_socket`,
//! every operation dispatches here.
//!
//! Delivery is the registry's: vsock CID 1 (local) and CID 2 (host,
//! looped back while no hypervisor transport is bound) and
//! loopback SCTP/DCCP/MPTCP peers deliver in-kernel; a non-local
//! SCTP/DCCP/MPTCP peer is `-ENETUNREACH` until a wire transport
//! binds the endpoint. That is the same honesty rule the rest of
//! the stack follows — a socket that is advertised must work, and
//! one whose datapath cannot work is refused by name.

use super::*;
use narf_net::alt_proto::{self, AltInfo, AltKind, VsockOptions};
use narf_net::local_ports::LocalPorts;

/// `VMADDR_CID_ANY` / `VMADDR_PORT_ANY` (vm_sockets.h).
const VMADDR_ANY: u32 = 0xffff_ffff;
/// `VMADDR_CID_LOCAL`: the loopback CID.
const VMADDR_CID_LOCAL: u32 = 1;
/// `VMADDR_CID_HOST`, accepted as a connect/sendto destination and
/// looped back by the registry while no transport is bound.
const VMADDR_CID_HOST: u32 = 2;
/// The socket option level of AF_VSOCK, and its options (vm_sockets.h).
const SOL_VSOCK: u32 = AF_VSOCK as u32;
const SO_VM_SOCKETS_BUFFER_SIZE: u32 = 0;
const SO_VM_SOCKETS_BUFFER_MIN_SIZE: u32 = 1;
const SO_VM_SOCKETS_BUFFER_MAX_SIZE: u32 = 2;
const SO_VM_SOCKETS_CONNECT_TIMEOUT_OLD: u32 = 6;
const SO_VM_SOCKETS_CONNECT_TIMEOUT_NEW: u32 = 8;

/// The send half was shut: what a blocked AF_VSOCK send waits for besides
/// room, and `vsock_poll` does not show. No poll event has this bit.
pub(super) const SEND_SHUT: u32 = 1 << 16;
/// The levels that an endpoint's readiness cell holds.
pub(super) const LEVELS: u32 = narf_filesystem::POLL_IN
    | narf_filesystem::POLL_OUT
    | narf_filesystem::POLL_HUP
    | crate::epoll::EPOLLRDHUP
    | SEND_SHUT;

/// Live `SocketFile`s by alt-protocol endpoint id, so a send /
/// connect / shutdown / close can wake the peer socket's readiness
/// cell (the registry itself knows endpoints, not files).
static ALT_SOCKETS: IrqSafeSpinLock<TcbChunks<(u32, TcbWeak<SocketFile>)>> =
    IrqSafeSpinLock::new(TcbChunks::new());

/// Register a freshly created (or accepted) alt-protocol socket.
pub(super) fn register_alt_socket(id: u32, sock: &TcbArc<SocketFile>) {
    let mut g = ALT_SOCKETS.lock();
    g.retain(|(_, w)| w.strong_count() > 0);
    g.push((id, TcbArc::downgrade(sock)));
}

/// Publish endpoint `id`'s current poll level on its socket's
/// readiness cell and wake its waiters.
pub(super) fn wake_alt_socket(id: u32) {
    let sock = {
        let mut g = ALT_SOCKETS.lock();
        g.retain(|(_, w)| w.strong_count() > 0);
        g.iter()
            .find(|(eid, _)| *eid == id)
            .and_then(|(_, w)| w.upgrade())
    };
    if let Some(sock) = sock {
        let bits = sock.publish_alt_level(id);
        if bits != 0 {
            sock.dgram_readiness.notify(bits);
        }
    }
}

/// Wake every endpoint whose level an operation on `id` may have
/// changed: the endpoint itself and its connected peer. A connect
/// also changes the listener, which the caller wakes by the
/// destination lookup in [`SocketFile::dispatch_alt`].
fn wake_alt_pair(id: u32) {
    wake_alt_socket(id);
    if let Some(peer) = alt_proto::alt_peer_id(id) {
        wake_alt_socket(peer);
    }
}

/// Close endpoint `id` and wake whoever that is an event for, a thread that
/// still waits on the socket itself included.
pub(super) fn close_alt_endpoint(id: u32) {
    for told in alt_proto::alt_close(id) {
        wake_alt_socket(told);
    }
    wake_alt_socket(id);
}

/// Map a registry errno onto the socket layer's error type.
fn alt_err(errno: i32) -> SockError {
    SockError::from_stack(errno)
}

/// Build a `sockaddr_vm` body: `svm_reserved1`, `svm_port`,
/// `svm_cid`, `svm_zero[4]` (native order, as the UAPI defines).
fn make_sockaddr_vm(cid: u32, port: u32) -> SockAddr {
    let mut body = Vec::with_capacity(14);
    body.extend_from_slice(&0u16.to_ne_bytes());
    body.extend_from_slice(&port.to_ne_bytes());
    body.extend_from_slice(&cid.to_ne_bytes());
    body.resize(14, 0);
    SockAddr {
        family: AF_VSOCK,
        body,
    }
}

/// Parse a `sockaddr_vm` into (cid, port).
fn parse_sockaddr_vm(addr: &SockAddr) -> Result<(u32, u32), SockError> {
    if addr.family != AF_VSOCK {
        return Err(SockError::AfNoSupport);
    }
    if addr.body.len() < 10 {
        return Err(SockError::InvalidArg);
    }
    let port = u32::from_ne_bytes([addr.body[2], addr.body[3], addr.body[4], addr.body[5]]);
    let cid = u32::from_ne_bytes([addr.body[6], addr.body[7], addr.body[8], addr.body[9]]);
    Ok((cid, port))
}

impl SocketFile {
    /// This socket's alt-protocol endpoint id, when it has one.
    pub(super) fn alt_id(&self) -> Option<u32> {
        match &*self.state.lock() {
            SocketState::AltProto { id } => Some(*id),
            _ => None,
        }
    }

    /// Put the level of endpoint `id`, this socket's, into the readiness cell,
    /// and return it.
    pub(super) fn publish_alt_level(&self, id: u32) -> u32 {
        let bits = alt_poll_bits(id, self.kind) & LEVELS;
        self.dgram_readiness.set(bits, LEVELS & !bits);
        bits
    }

    /// What a blocked send waits for.
    pub(crate) fn send_wait_interest(&self) -> u32 {
        let room = narf_filesystem::POLL_OUT | narf_filesystem::POLL_HUP;
        if self.is_alt_stream() {
            room | SEND_SHUT
        } else {
            room
        }
    }

    /// The network namespace whose names this socket binds and looks up.
    fn alt_net_ns(&self) -> u64 {
        if self.domain == AF_VSOCK {
            alt_proto::vsock_name_ns(self.net_ns_id())
        } else {
            self.net_ns_id()
        }
    }

    /// Tell the registry `SO_SNDBUF` and `SO_RCVBUF`, and wake the senders that
    /// have room now (`sk_setsockopt`: "Wake up sending tasks if we upped the
    /// value.").
    pub(super) fn set_alt_buffers(&self, id: u32) {
        let (sndbuf, rcvbuf) = {
            let o = self.options.lock();
            (o.sndbuf as usize, o.rcvbuf as usize)
        };
        for sender in alt_proto::alt_set_buffers(id, sndbuf, rcvbuf) {
            wake_alt_socket(sender);
        }
        wake_alt_pair(id);
    }

    /// The errno for a socket option of `level` that AF_VSOCK does not know: a
    /// datagram socket has those of SOL_SOCKET only (`vsock_dgram_ops`), another
    /// one its own too (`vsock_connectible_setsockopt`).
    fn vsock_level_error(&self, level: u32) -> Option<SockError> {
        if self.domain != AF_VSOCK || level == SOL_SOCKET {
            None
        } else if self.kind == SOCK_DGRAM {
            Some(SockError::NotSupported)
        } else {
            (level != SOL_VSOCK).then_some(SockError::NoProtoOpt)
        }
    }

    /// `vsock_connectible_setsockopt`.
    fn set_vsock_option(&self, id: u32, name: u32, value: &[u8]) -> Result<(), SockError> {
        let word = |at: usize| {
            value
                .get(at..at + 8)
                .and_then(|raw| <[u8; 8]>::try_from(raw).ok())
                .ok_or(SockError::InvalidArg)
        };
        match name {
            SO_VM_SOCKETS_BUFFER_SIZE
            | SO_VM_SOCKETS_BUFFER_MIN_SIZE
            | SO_VM_SOCKETS_BUFFER_MAX_SIZE => {
                let size = u64::from_ne_bytes(word(0)?);
                alt_proto::set_vsock_options(id, |o| match name {
                    SO_VM_SOCKETS_BUFFER_SIZE => o.set_buffer_size(size),
                    SO_VM_SOCKETS_BUFFER_MIN_SIZE => {
                        o.buffer_min_size = size;
                        o.set_buffer_size(o.buffer_size);
                    }
                    _ => {
                        o.buffer_max_size = size;
                        o.set_buffer_size(o.buffer_size);
                    }
                });
                // `notify_buffer_size`: either end may have room now.
                wake_alt_pair(id);
                Ok(())
            }
            SO_VM_SOCKETS_CONNECT_TIMEOUT_OLD | SO_VM_SOCKETS_CONNECT_TIMEOUT_NEW => {
                let (sec, usec) = (i64::from_ne_bytes(word(0)?), i64::from_ne_bytes(word(8)?));
                if sec < 0 || !(0..1_000_000).contains(&usec) || sec >= i64::MAX / 100 - 1 {
                    return Err(SockError::Stack(errno::ERANGE as i32));
                }
                // Whole ticks (100 a second), and 0 for the default.
                let ticks = sec as u64 * 100 + (usec as u64).div_ceil(10_000);
                alt_proto::set_vsock_options(id, |o| {
                    o.connect_timeout_ns = if ticks == 0 {
                        VsockOptions::default().connect_timeout_ns
                    } else {
                        ticks.saturating_mul(10_000_000)
                    };
                });
                Ok(())
            }
            _ => Err(SockError::NoProtoOpt),
        }
    }

    /// `vsock_connectible_getsockopt`.
    fn get_vsock_option(&self, id: u32, name: u32, buf: &mut [u8]) -> SocketOpResult {
        let Some(o) = alt_proto::vsock_options(id) else {
            return SocketOpResult::Err(SockError::InvalidArg);
        };
        let ns = o.connect_timeout_ns;
        let (words, len) = match name {
            SO_VM_SOCKETS_BUFFER_SIZE => ([o.buffer_size, 0], 8),
            SO_VM_SOCKETS_BUFFER_MIN_SIZE => ([o.buffer_min_size, 0], 8),
            SO_VM_SOCKETS_BUFFER_MAX_SIZE => ([o.buffer_max_size, 0], 8),
            SO_VM_SOCKETS_CONNECT_TIMEOUT_OLD | SO_VM_SOCKETS_CONNECT_TIMEOUT_NEW => {
                ([ns / 1_000_000_000, ns % 1_000_000_000 / 1000], 16)
            }
            _ => return SocketOpResult::Err(SockError::NoProtoOpt),
        };
        if buf.len() < len {
            return SocketOpResult::Err(SockError::InvalidArg);
        }
        for (out, word) in buf[..len].chunks_exact_mut(8).zip(words) {
            out.copy_from_slice(&word.to_ne_bytes());
        }
        SocketOpResult::OptValue { n: len }
    }

    /// Whether `dest`, a key of [`Self::alt_dest`], can be reached: it is an
    /// address of this socket's own network namespace, or a CID that is
    /// looped back.
    fn alt_dest_is_local(&self, dest: u32) -> bool {
        match self.domain {
            AF_VSOCK => matches!(dest, VMADDR_CID_LOCAL | VMADDR_CID_HOST),
            AF_INET => {
                dest == 0 || narf_net::iface::is_local_addr_in(self.net_ns_id(), dest.to_be_bytes())
            }
            // `alt_dest` refuses every other IPv6 address itself.
            _ => true,
        }
    }

    /// A connection of the registry that is no SCTP or DCCP one: MPTCP or
    /// AF_VSOCK.
    fn is_alt_stream(&self) -> bool {
        match self.domain {
            AF_VSOCK => self.kind != SOCK_DGRAM,
            AF_INET | AF_INET6 => self.kind == SOCK_STREAM && self.protocol == IPPROTO_MPTCP,
            _ => false,
        }
    }

    /// Whether a blocking send on this stream waits in place until all of
    /// it is queued, one [`Self::stream_sendmsg`] after the other.
    pub(crate) fn sends_in_units(&self) -> bool {
        self.kind == SOCK_STREAM && (self.domain == AF_UNIX || self.is_alt_stream())
    }

    /// Whether a `write` or `writev` is one message, whatever its length: SCTP,
    /// DCCP and AF_VSOCK without its streams.
    pub(crate) fn writes_are_messages(&self) -> bool {
        match self.domain {
            AF_VSOCK => self.kind != SOCK_STREAM,
            AF_INET | AF_INET6 => {
                self.kind != SOCK_RAW && matches!(self.protocol, IPPROTO_SCTP | IPPROTO_DCCP)
            }
            _ => false,
        }
    }

    /// Queue what there is room for of `buf` on a [`Self::sends_in_units`]
    /// stream. `fds` and `cred` are for AF_UNIX.
    pub(crate) fn stream_sendmsg(
        &self,
        buf: &[u8],
        fds: Vec<ScmRightsFile>,
        cred: Option<Ucred>,
    ) -> Result<usize, SockError> {
        if self.is_alt_stream() {
            let id = self.alt_id().ok_or(SockError::NotConnected)?;
            self.alt_send_to_peer(id, buf).map_err(alt_err)
        } else {
            self.unix_sendmsg(buf, fds, cred)
        }
    }

    /// Send on the association of endpoint `id`, this socket's.
    fn alt_send_to_peer(&self, id: u32, buf: &[u8]) -> Result<usize, i32> {
        let sent = alt_proto::alt_send(id, buf)?;
        wake_alt_pair(id);
        Ok(sent)
    }

    /// Render an endpoint (addr, port) in this socket's family.
    fn alt_sockaddr(&self, addr: u32, port: u32) -> SockAddr {
        match self.domain {
            AF_VSOCK => make_sockaddr_vm(addr, port),
            AF_INET6 => {
                // The registry keys inet endpoints by IPv4 address;
                // the IPv6 surface maps ::1 onto the loopback key
                // and :: onto the wildcard (see `alt_dest`).
                let ip = if addr == 0x7f00_0001 {
                    let mut ip = [0u8; 16];
                    ip[15] = 1;
                    ip
                } else {
                    [0u8; 16]
                };
                make_sockaddr_in6(ip, port as u16)
            }
            _ => make_sockaddr_in(addr, port as u16),
        }
    }

    /// The local name of an alt-protocol socket (`getsockname`).
    pub(super) fn alt_local_addr(&self) -> Option<SockAddr> {
        let info = self.alt_id().and_then(alt_proto::alt_info)?;
        // An unbound vsock reports CID_ANY:PORT_ANY, as
        // `vsock_getname` does for a socket with no local address.
        if self.domain == AF_VSOCK && !info.bound {
            return Some(make_sockaddr_vm(VMADDR_ANY, VMADDR_ANY));
        }
        Some(self.alt_sockaddr(info.addr, info.port))
    }

    /// The peer name of an alt-protocol socket (`getpeername`).
    pub(super) fn alt_peer_addr(&self) -> Option<SockAddr> {
        let info = self.alt_id().and_then(alt_proto::alt_info)?;
        let (addr, port) = info.peer?;
        Some(self.alt_sockaddr(addr, port))
    }

    /// Parse a bind/connect/sendto destination into the registry's
    /// (addr, port) key, applying the family rules Linux applies
    /// before the protocol's own checks.
    fn alt_dest(&self, addr: &SockAddr, bind: bool) -> Result<(u32, u32), SockError> {
        if self.domain == AF_VSOCK {
            let (cid, port) = parse_sockaddr_vm(addr)?;
            if bind {
                // `__vsock_bind`: EINVAL for a socket that has a name comes
                // before what is wrong with the new one.
                let info = self.alt_id().and_then(alt_proto::alt_info);
                if info.is_some_and(|i| i.bound || i.peer.is_some()) {
                    return Err(SockError::InvalidArg);
                }
                // `vsock_bind`: only the local CID (or ANY) may be
                // bound; anything else is not a local address.
                if cid != VMADDR_ANY && cid != VMADDR_CID_LOCAL {
                    return Err(SockError::AddrNotAvail);
                }
                // `__vsock_bind_connectible`, `vmci_transport_dgram_bind`:
                // ports up to LAST_RESERVED_PORT are reserved.
                // The host's authority decides.
                if port <= alt_proto::VSOCK_LAST_RESERVED_PORT
                    && !crate::handlers::capable(CAP_NET_BIND_SERVICE)
                {
                    return Err(SockError::Access);
                }
                let cid = if cid == VMADDR_ANY { 0 } else { cid };
                let port = if port == VMADDR_ANY { 0 } else { port };
                return Ok((cid, port));
            }
            if cid == VMADDR_ANY || port == VMADDR_ANY {
                return Err(SockError::InvalidArg);
            }
            return Ok((cid, port));
        }
        if self.domain == AF_INET6 {
            let (ip, port) = inet6_sockaddr(addr)?;
            // `__inet6_bind` looks at the port before the address.
            if bind && self.port_denied(port) {
                return Err(SockError::Access);
            }
            let key = if ip == [0u8; 16] {
                0
            } else if ip[..15] == [0u8; 15] && ip[15] == 1 {
                0x7f00_0001
            } else if bind {
                return Err(SockError::AddrNotAvail);
            } else {
                return Err(SockError::NetUnreach);
            };
            return Ok((key, port as u32));
        }
        // AF_INET (SCTP/DCCP/MPTCP).
        if addr.family != AF_INET {
            return Err(SockError::AfNoSupport);
        }
        let (ip, port) = parse_sockaddr_in(addr).ok_or(SockError::InvalidArg)?;
        if bind {
            if self.port_denied(port) {
                return Err(SockError::Access);
            }
            if !inet4_bindable(self.net_ns_id(), ip, false) {
                return Err(SockError::AddrNotAvail);
            }
        }
        Ok((ip, port as u32))
    }

    /// Whether this endpoint is message-oriented (datagram /
    /// seqpacket delivery) rather than a byte stream.
    fn alt_is_message(&self, info: &AltInfo) -> bool {
        matches!(
            info.kind,
            AltKind::VsockDgram | AltKind::Sctp | AltKind::Dccp
        )
    }

    /// The ports the kernel may give this socket.
    fn alt_ports(&self) -> LocalPorts {
        let range = self.options.lock().ext.ip_local_port_range;
        LocalPorts::of(self.net_ns_id(), range)
    }

    /// Dispatch one operation on an alt-protocol socket.
    pub(super) fn dispatch_alt(self: &TcbArc<Self>, op: SocketOp<'_>) -> SocketOpResult {
        let Some(id) = self.alt_id() else {
            return SocketOpResult::Err(SockError::NotSupported);
        };
        let info = alt_proto::alt_info(id);
        match op {
            SocketOp::Bind { addr } => {
                let (dest, port) = match self.alt_dest(&addr, true) {
                    Ok(v) => v,
                    Err(e) => return SocketOpResult::Err(e),
                };
                match alt_proto::alt_bind(id, self.alt_net_ns(), dest, port, &self.alt_ports()) {
                    Ok(_) => SocketOpResult::Ok(0),
                    Err(e) => SocketOpResult::Err(alt_err(e)),
                }
            }
            SocketOp::Listen { backlog } => {
                let Some(info) = info else {
                    return SocketOpResult::Err(SockError::InvalidArg);
                };
                // `vsock_listen` has no datagram listener.
                if info.kind == AltKind::VsockDgram {
                    return SocketOpResult::Err(SockError::NotSupported);
                }
                if info.peer.is_some() {
                    return SocketOpResult::Err(SockError::InvalidArg);
                }
                // An unbound listener autobinds an ephemeral port
                // (`vsock_listen` / `inet_listen`).
                if !info.bound {
                    let ports = self.alt_ports();
                    if let Err(e) = alt_proto::alt_bind(id, self.alt_net_ns(), 0, 0, &ports) {
                        return SocketOpResult::Err(alt_err(e));
                    }
                }
                match alt_proto::alt_listen(
                    id,
                    narf_lib::sysctl::tcp::of(self.alt_net_ns()).clamp_backlog(backlog as usize),
                ) {
                    Ok(()) => {
                        wake_alt_socket(id);
                        SocketOpResult::Ok(0)
                    }
                    Err(e) => SocketOpResult::Err(alt_err(e)),
                }
            }
            SocketOp::Accept => {
                let Some(info) = info else {
                    return SocketOpResult::Err(SockError::InvalidArg);
                };
                if !info.listening {
                    return SocketOpResult::Err(SockError::InvalidArg);
                }
                match alt_proto::alt_accept(id) {
                    Ok(accepted_id) => {
                        let socket = SocketFile::with_alt_endpoint(
                            self.domain,
                            self.kind,
                            self.protocol,
                            self.net_ns_id(),
                            accepted_id,
                        );
                        socket.set_local_cred(self.local_cred());
                        #[cfg(feature = "container")]
                        let namespace = self.net_namespace.lock().clone();
                        #[cfg(feature = "container")]
                        if let Some(namespace) = namespace {
                            socket.set_net_namespace(namespace);
                        }
                        // `sctp_copy_sock`, `mptcp_sk_clone_init`: the options
                        // of the listener. AF_VSOCK has its own in the endpoint.
                        if self.domain != AF_VSOCK {
                            let options = self.options.lock().clone();
                            *socket.options.lock() = options;
                        }
                        wake_alt_socket(id);
                        let peer = socket.alt_peer_addr();
                        SocketOpResult::Accepted { socket, peer }
                    }
                    Err(e) => SocketOpResult::Err(alt_err(e)),
                }
            }
            SocketOp::Connect { addr } => {
                if addr.family == AF_UNSPEC {
                    // `connect(AF_UNSPEC)` dissolves a datagram
                    // association; a stream socket refuses it.
                    let message = info.is_some_and(|i| self.alt_is_message(&i));
                    if !message || self.kind == SOCK_STREAM {
                        return SocketOpResult::Err(SockError::InvalidArg);
                    }
                    return match alt_proto::alt_disconnect(id) {
                        Ok(()) => SocketOpResult::Ok(0),
                        Err(e) => SocketOpResult::Err(alt_err(e)),
                    };
                }
                let (dest, port) = match self.alt_dest(&addr, false) {
                    Ok(v) => v,
                    Err(e) => return SocketOpResult::Err(e),
                };
                if self.domain != AF_VSOCK && port == 0 {
                    return SocketOpResult::Err(SockError::InvalidArg);
                }
                // Only local peers can be reached (see the module docs).
                if !self.alt_dest_is_local(dest) && info.is_some_and(|i| i.peer.is_none()) {
                    return SocketOpResult::Err(SockError::NetUnreach);
                }
                let ports = self.alt_ports();
                match alt_proto::alt_connect(id, self.alt_net_ns(), dest, port, &ports) {
                    Ok(()) => {
                        // The listener (stream) or bound peer
                        // (datagram) changed level too.
                        if let Some(listener) = alt_proto::alt_lookup(
                            info.map(|i| i.kind).unwrap_or(AltKind::VsockStream),
                            self.alt_net_ns(),
                            dest,
                            port,
                        ) {
                            wake_alt_socket(listener);
                        }
                        wake_alt_pair(id);
                        SocketOpResult::Ok(0)
                    }
                    Err(e) => SocketOpResult::Err(alt_err(e)),
                }
            }
            SocketOp::Send { buf, flags, addr } => {
                if flags & MSG_OOB != 0 {
                    return SocketOpResult::Err(SockError::NotSupported);
                }
                let Some(info) = info else {
                    return SocketOpResult::Err(SockError::InvalidArg);
                };
                let result = if let Some(addr) = addr.filter(|_| info.peer.is_none()) {
                    if !self.alt_is_message(&info) {
                        return SocketOpResult::Err(SockError::NotConnected);
                    }
                    let (dest, port) = match self.alt_dest(&addr, false) {
                        Ok(v) => v,
                        Err(e) => return SocketOpResult::Err(e),
                    };
                    if !self.alt_dest_is_local(dest) {
                        return SocketOpResult::Err(SockError::NetUnreach);
                    }
                    let net = self.alt_net_ns();
                    let r = alt_proto::alt_sendto(id, net, dest, port, buf, &self.alt_ports());
                    if r.is_ok() {
                        if let Some(peer) = alt_proto::alt_lookup(info.kind, net, dest, port) {
                            wake_alt_socket(peer);
                        }
                    }
                    r
                } else if info.peer.is_some() {
                    self.alt_send_to_peer(id, buf)
                } else if self.alt_is_message(&info) {
                    return SocketOpResult::Err(SockError::DestAddrReq);
                } else {
                    return SocketOpResult::Err(SockError::NotConnected);
                };
                match result {
                    Ok(n) => SocketOpResult::Ok(n as u64),
                    Err(e) => SocketOpResult::Err(alt_err(e)),
                }
            }
            SocketOp::Recv { buf, flags } => {
                let Some(info) = info else {
                    return SocketOpResult::Err(SockError::InvalidArg);
                };
                // A stream receive with no association is
                // -ENOTCONN, not the EOF an empty queue would
                // otherwise spell; a listener likewise.
                if !self.alt_is_message(&info) && info.peer.is_none() {
                    return SocketOpResult::Err(SockError::NotConnected);
                }
                match alt_proto::alt_recv_from(id, buf, flags & MSG_PEEK != 0) {
                    Ok(received) => {
                        wake_alt_socket(id);
                        for sender in received.senders {
                            wake_alt_socket(sender);
                        }
                        let (n, full) = (received.copied, received.full_len);
                        let (src_addr, src_port) = received.source;
                        let peer = if self.alt_is_message(&info) && full > 0 {
                            Some(self.alt_sockaddr(src_addr, src_port))
                        } else {
                            self.alt_peer_addr()
                        };
                        if full > n {
                            SocketOpResult::ReceivedTruncated {
                                copied: n,
                                full_len: full,
                                peer,
                            }
                        } else {
                            SocketOpResult::Received { n, peer }
                        }
                    }
                    Err(e) => SocketOpResult::Err(alt_err(e)),
                }
            }
            SocketOp::Shutdown { how } => {
                if how > 2 {
                    return SocketOpResult::Err(SockError::InvalidArg);
                }
                let Some(info) = info else {
                    return SocketOpResult::Err(SockError::InvalidArg);
                };
                if info.peer.is_none() && !info.listening {
                    return SocketOpResult::Err(SockError::NotConnected);
                }
                match alt_proto::alt_shutdown(id, how) {
                    Ok(()) => {
                        self.record_shutdown(how);
                        wake_alt_pair(id);
                        SocketOpResult::Ok(0)
                    }
                    Err(e) => SocketOpResult::Err(alt_err(e)),
                }
            }
            SocketOp::GetSockName => match self.alt_local_addr() {
                Some(a) => SocketOpResult::Addr(a),
                None => SocketOpResult::Err(SockError::NotConnected),
            },
            SocketOp::GetPeerName => match self.alt_peer_addr() {
                Some(a) => SocketOpResult::Addr(a),
                None => SocketOpResult::Err(SockError::NotConnected),
            },
            SocketOp::SetSockOpt { level, name, value } => {
                if let Some(e) = self.vsock_level_error(level) {
                    return SocketOpResult::Err(e);
                }
                if self.domain == AF_VSOCK && level == SOL_VSOCK {
                    return match self.set_vsock_option(id, name, value) {
                        Ok(()) => SocketOpResult::Ok(0),
                        Err(e) => SocketOpResult::Err(e),
                    };
                }
                let result = self.handle_setsockopt(level, name, value);
                if level == SOL_SOCKET {
                    self.set_alt_buffers(id);
                }
                result
            }
            SocketOp::GetSockOpt { level, name, buf } => {
                if let Some(e) = self.vsock_level_error(level) {
                    return SocketOpResult::Err(e);
                }
                if self.domain == AF_VSOCK && level == SOL_VSOCK {
                    return self.get_vsock_option(id, name, buf);
                }
                self.handle_getsockopt(level, name, buf)
            }
        }
    }
}

/// Poll bits for alt-protocol endpoint `id` of socket type `kind`,
/// from its registry snapshot. A listener is readable with a
/// pending connection; an endpoint is writable while a send has room, and
/// readable with queued data or a receive EOF. After its send half shut, an
/// AF_VSOCK one is no longer writable (`vsock_poll`), another always is
/// (`tcp_poll`); [`SEND_SHUT`] says so for both.
/// An unconnected stream socket reports the TCP_CLOSE `HUP|OUT`
/// the other stream families report, a datagram one `OUT`.
pub(super) fn alt_poll_bits(id: u32, kind: u32) -> u32 {
    use narf_filesystem::{POLL_HUP, POLL_IN, POLL_OUT, POLL_RDNORM, POLL_WRNORM};
    let Some(info) = alt_proto::alt_info(id) else {
        return POLL_HUP;
    };
    if info.listening {
        return if info.pending > 0 {
            POLL_IN | POLL_RDNORM
        } else {
            0
        };
    }
    let mut bits = 0;
    if info.queued > 0 || (info.shutdown_rd && info.peer.is_some()) {
        bits |= POLL_IN;
        if kind == SOCK_STREAM {
            bits |= POLL_RDNORM;
        }
        if info.shutdown_rd {
            bits |= crate::epoll::EPOLLRDHUP;
        }
    }
    let writable = if info.shutdown_wr {
        bits |= SEND_SHUT;
        !info.kind.is_vsock()
    } else {
        info.has_room
    };
    if writable {
        bits |= POLL_OUT | POLL_WRNORM;
    }
    if info.peer.is_none() && kind == SOCK_STREAM {
        bits |= POLL_HUP;
    }
    if info.shutdown_rd && info.shutdown_wr {
        bits |= POLL_HUP;
    }
    bits
}
