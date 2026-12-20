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
use narf_net::alt_proto::{self, AltInfo, AltKind};

/// `VMADDR_CID_ANY` / `VMADDR_PORT_ANY` (vm_sockets.h).
const VMADDR_ANY: u32 = 0xffff_ffff;
/// `VMADDR_CID_LOCAL`: the loopback CID.
const VMADDR_CID_LOCAL: u32 = 1;
// `VMADDR_CID_HOST` (2) is accepted as a connect/sendto destination
// and looped back by the registry while no transport is bound.

/// Live `SocketFile`s by alt-protocol endpoint id, so a send /
/// connect / shutdown / close can wake the peer socket's readiness
/// cell (the registry itself knows endpoints, not files).
static ALT_SOCKETS: IrqSafeSpinLock<Vec<(u32, Weak<SocketFile>)>> =
    IrqSafeSpinLock::new(Vec::new());

/// Register a freshly created (or accepted) alt-protocol socket.
pub(super) fn register_alt_socket(id: u32, sock: &Arc<SocketFile>) {
    let mut g = ALT_SOCKETS.lock();
    g.retain(|(_, w)| w.strong_count() > 0);
    g.push((id, Arc::downgrade(sock)));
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
        let bits = sock.alt_poll_bits();
        let both = narf_filesystem::POLL_IN
            | narf_filesystem::POLL_OUT
            | narf_filesystem::POLL_HUP
            | crate::epoll::EPOLLRDHUP;
        sock.dgram_readiness.set(bits & both, both & !bits);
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

    /// Poll bits for this alt-protocol endpoint.
    pub(super) fn alt_poll_bits(&self) -> u32 {
        match self.alt_id() {
            Some(id) => alt_poll_bits_for(id, self.kind),
            None => narf_filesystem::POLL_HUP,
        }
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
                // `vsock_bind`: only the local CID (or ANY) may be
                // bound; anything else is not a local address.
                if cid != VMADDR_ANY && cid != VMADDR_CID_LOCAL {
                    return Err(SockError::AddrNotAvail);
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
            if inet_port_denied(port) {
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

    /// Dispatch one operation on an alt-protocol socket.
    pub(super) fn dispatch_alt(self: &Arc<Self>, op: SocketOp<'_>) -> SocketOpResult {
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
                match alt_proto::alt_bind(id, dest, port) {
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
                    if let Err(e) = alt_proto::alt_bind(id, 0, 0) {
                        return SocketOpResult::Err(alt_err(e));
                    }
                }
                match alt_proto::alt_listen(id, backlog as usize) {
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
                match alt_proto::alt_connect(id, dest, port) {
                    Ok(()) => {
                        // The listener (stream) or bound peer
                        // (datagram) changed level too.
                        if let Some(listener) = alt_proto::alt_lookup(
                            info.map(|i| i.kind).unwrap_or(AltKind::VsockStream),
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
                    let r = alt_proto::alt_sendto(id, dest, port, buf);
                    if r.is_ok() {
                        if let Some(peer) = alt_proto::alt_lookup(info.kind, dest, port) {
                            wake_alt_socket(peer);
                        }
                    }
                    r
                } else if info.peer.is_some() {
                    let r = alt_proto::alt_send(id, buf);
                    if r.is_ok() {
                        wake_alt_pair(id);
                    }
                    r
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
                    Ok((n, full, src_addr, src_port)) => {
                        wake_alt_socket(id);
                        let peer = if self.alt_is_message(&info) && full > 0 {
                            Some(self.alt_sockaddr(src_addr, src_port))
                        } else {
                            self.alt_peer_addr()
                        };
                        if full > n && self.alt_is_message(&info) {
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
                self.handle_setsockopt(level, name, value)
            }
            SocketOp::GetSockOpt { level, name, buf } => self.handle_getsockopt(level, name, buf),
        }
    }
}

/// Poll bits for alt-protocol endpoint `id` of socket type `kind`,
/// from its registry snapshot. A listener is readable with a
/// pending connection; a connected endpoint is writable until its
/// send half shuts and readable with queued data or a receive EOF;
/// an unconnected stream socket reports the TCP_CLOSE `HUP|OUT`
/// the other stream families report, a datagram one `OUT`.
pub(super) fn alt_poll_bits_for(id: u32, kind: u32) -> u32 {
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
    if !info.shutdown_wr {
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
