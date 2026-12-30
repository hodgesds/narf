// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux sources for portions of this file:
// - net/can/af_can.c (GPL-2.0-or-later): can_create protocol
//   selection, can_getname.
// - net/can/raw.c, net/can/bcm.c, net/can/isotp.c,
//   net/can/j1939/socket.c (GPL-2.0-or-later): the
//   proto_ops of each PF_CAN protocol.
// - include/uapi/linux/can.h, include/uapi/linux/can/raw.h,
//   include/uapi/linux/can/bcm.h,
//   include/uapi/linux/can/isotp.h,
//   include/uapi/linux/can/j1939.h (GPL-2.0-or-later with
//   Linux-syscall-note): sockaddr_can and option numbering.
// Modified for NARF. Attribution updated 2026-12-20.
// Linux kernel credits: see LICENSES.md.

//! `PF_CAN` sockets: `CAN_RAW`, `CAN_BCM`, `CAN_ISOTP` and
//! `CAN_J1939` over the CAN framework in `narf_net::can`.
//!
//! `validate_socket_create` has already applied
//! `can_create`'s checks (registered protocol, `SOCK_RAW`
//! for `CAN_RAW`, `SOCK_DGRAM` for the rest). What crosses
//! the syscall boundary here: `sockaddr_can` bind/connect/
//! sendto addresses, each protocol's message shape
//! (frames, BCM configuration messages, ISO-TP/J1939
//! payloads), its `SOL_CAN_*` options, `SOL_SOCKET`
//! options, and `-EOPNOTSUPP` for the `sock_no_*`
//! operations.
//!
//! Ancillary data (`SCM_J1939_*` cmsg, timestamps) has no
//! channel in the socket dispatch layer, so `recvmsg`
//! reports the peer through `sockaddr_can` only; the
//! J1939 error queue is drained with `MSG_ERRQUEUE`.

use super::*;

use narf_net::can::{self, CanAddr, CanSock};

/// `AF_CAN` / `PF_CAN`.
pub const AF_CAN: u16 = can::AF_CAN;
/// `CAN_RAW` (`SOCK_RAW`).
pub const CAN_RAW: u32 = can::CAN_RAW;
/// `CAN_BCM` (`SOCK_DGRAM`).
pub const CAN_BCM: u32 = can::CAN_BCM;
/// `CAN_ISOTP` (`SOCK_DGRAM`).
pub const CAN_ISOTP: u32 = can::CAN_ISOTP;
/// `CAN_J1939` (`SOCK_DGRAM`).
pub const CAN_J1939: u32 = can::CAN_J1939;
/// `CAN_NPROTO`: protocol numbers at or above this are
/// `-EINVAL` in `can_create`; below it, the reserved
/// protocols (TP16, TP20, MCNET, protocol 0) are
/// `-EPROTONOSUPPORT`.
pub const CAN_NPROTO: u32 = can::CAN_NPROTO;
/// `SOL_CAN_RAW`.
pub const SOL_CAN_RAW: u32 = can::SOL_CAN_RAW;
/// `SOL_CAN_BCM`.
pub const SOL_CAN_BCM: u32 = can::SOL_CAN_BCM;
/// `SOL_CAN_ISOTP`.
pub const SOL_CAN_ISOTP: u32 = can::SOL_CAN_ISOTP;
/// `SOL_CAN_J1939`.
pub const SOL_CAN_J1939: u32 = can::SOL_CAN_J1939;

fn sock_err(e: i32) -> SocketOpResult {
    SocketOpResult::Err(SockError::from_stack(e))
}

fn read_int(value: &[u8]) -> Option<i32> {
    value
        .get(..4)
        .map(|b| i32::from_ne_bytes([b[0], b[1], b[2], b[3]]))
}

fn put_int(buf: &mut [u8], v: i32) -> SocketOpResult {
    let bytes = v.to_ne_bytes();
    let n = buf.len().min(bytes.len());
    buf[..n].copy_from_slice(&bytes[..n]);
    SocketOpResult::OptValue { n }
}

fn put_bytes(buf: &mut [u8], bytes: &[u8]) -> SocketOpResult {
    let n = buf.len().min(bytes.len());
    buf[..n].copy_from_slice(&bytes[..n]);
    SocketOpResult::OptValue { n }
}

// `struct sockaddr_can` wire layout: family (2 bytes, held
// separately by `SockAddr`), padding (2), `can_ifindex`
// (4), then the union at offset 8 — `tp.rx_id`/`tp.tx_id`
// or `j1939.name`/`j1939.pgn`/`j1939.addr`. In body terms
// (after the family) that is padding at 0, ifindex at 2,
// union at 6.
fn sockaddr_can(addr: CanAddr) -> SockAddr {
    let mut body = alloc::vec![0u8; can::SOCKADDR_CAN_LEN - 2];
    body[2..6].copy_from_slice(&(addr.ifindex as i32).to_ne_bytes());
    body[6..10].copy_from_slice(&addr.rx_id.to_ne_bytes());
    body[10..14].copy_from_slice(&addr.tx_id.to_ne_bytes());
    // The J1939 union overlaps the TP union; a J1939
    // address carries name/pgn/addr instead.
    if addr.name != can::j1939::NO_NAME
        || addr.pgn != can::j1939::NO_PGN
        || addr.addr != can::j1939::NO_ADDR
    {
        body[6..14].copy_from_slice(&addr.name.to_ne_bytes());
        body[14..18].copy_from_slice(&addr.pgn.to_ne_bytes());
        body[18] = addr.addr;
    }
    SockAddr {
        family: AF_CAN,
        body,
    }
}

/// Parse a `sockaddr_can`: every protocol requires the
/// full structure and the `AF_CAN` family.
fn parse_sockaddr_can(addr: &SockAddr) -> Result<CanAddr, SocketOpResult> {
    if 2 + addr.body.len() < can::SOCKADDR_CAN_LEN || addr.family != AF_CAN {
        return Err(SocketOpResult::Err(SockError::InvalidArg));
    }
    let body = &addr.body;
    let ifindex = i32::from_ne_bytes([body[2], body[3], body[4], body[5]]);
    if ifindex < 0 {
        return Err(SocketOpResult::Err(SockError::InvalidArg));
    }
    Ok(CanAddr {
        ifindex: ifindex as u32,
        rx_id: u32::from_ne_bytes([body[6], body[7], body[8], body[9]]),
        tx_id: u32::from_ne_bytes([body[10], body[11], body[12], body[13]]),
        name: u64::from_ne_bytes([
            body[6], body[7], body[8], body[9], body[10], body[11], body[12], body[13],
        ]),
        pgn: u32::from_ne_bytes([body[14], body[15], body[16], body[17]]),
        addr: body[18],
    })
}

/// `future`, unless a signal comes first (`None`). Nothing is
/// waited for where the caller cannot sleep.
fn wait_interruptible<F: core::future::Future>(future: F) -> Option<Option<F::Output>> {
    narf_scheduler::stackful::current_stackful_waker()?;
    crate::handlers::poll_blocking(narf_filesystem::killable::interruptible(future))
}

/// `isotp_sendmsg`, which waits for the end of the transfer
/// with `CAN_ISOTP_WAIT_TX_DONE`.
fn isotp_send(sock: &CanSock, buf: &[u8]) -> SocketOpResult {
    let gen = match sock.isotp_start(buf) {
        Ok(Some(gen)) => gen,
        Ok(None) => return SocketOpResult::Ok(buf.len() as u64),
        Err(e) => return sock_err(e),
    };
    match wait_interruptible(sock.isotp_sent(gen)) {
        Some(Some(Err(e))) => sock_err(e),
        // "err_event_drop": a signal ends the transfer.
        Some(None) => {
            sock.isotp_abandon(gen);
            SocketOpResult::Err(SockError::Restart)
        }
        Some(Some(Ok(()))) | None => SocketOpResult::Ok(buf.len() as u64),
    }
}

impl SocketFile {
    /// Protocol create past `validate_socket_create`'s
    /// checks: join the framework's socket fan-out in this
    /// socket's network namespace.
    pub(crate) fn init_can(&self) {
        let (rcvbuf, broadcast) = {
            let options = self.options.lock();
            (options.rcvbuf as usize, options.broadcast)
        };
        let sock = CanSock::create_proto(self.net_ns_id(), rcvbuf, self.protocol);
        sock.set_broadcast(broadcast);
        *self.state.lock() = SocketState::Can { sock };
    }

    fn can_sock(&self) -> Option<Arc<CanSock>> {
        match &*self.state.lock() {
            SocketState::Can { sock } => Some(sock.clone()),
            _ => None,
        }
    }

    /// The `proto_ops` of the four PF_CAN protocols.
    pub(super) fn dispatch_can(self: &TcbArc<Self>, op: SocketOp<'_>) -> SocketOpResult {
        let Some(sock) = self.can_sock() else {
            return SocketOpResult::Err(SockError::BadFd);
        };
        match op {
            SocketOp::Bind { addr } => {
                let addr = match parse_sockaddr_can(&addr) {
                    Ok(addr) => addr,
                    Err(result) => return result,
                };
                match sock.bind_addr(addr) {
                    Ok(()) => SocketOpResult::Ok(0),
                    Err(e) => sock_err(e),
                }
            }
            SocketOp::Connect { addr } => {
                let addr = match parse_sockaddr_can(&addr) {
                    Ok(addr) => addr,
                    Err(result) => return result,
                };
                match sock.connect_addr(addr) {
                    Ok(()) => SocketOpResult::Ok(0),
                    Err(e) => sock_err(e),
                }
            }
            SocketOp::Send { buf, addr, .. } => {
                let addr = match addr {
                    Some(addr) => match parse_sockaddr_can(&addr) {
                        Ok(addr) => Some(addr),
                        Err(result) => return result,
                    },
                    None => None,
                };
                if sock.protocol() == CAN_ISOTP {
                    return isotp_send(&sock, buf);
                }
                match sock.send_msg(buf, addr) {
                    Ok(n) => SocketOpResult::Ok(n as u64),
                    Err(e) => sock_err(e),
                }
            }
            SocketOp::Recv { buf, flags } => {
                const MSG_PEEK: u32 = 0x02;
                const MSG_ERRQUEUE: u32 = 0x2000;
                match sock.recv_msg(buf, flags & MSG_PEEK != 0, flags & MSG_ERRQUEUE != 0) {
                    Ok((copied, full_len, peer)) if copied < full_len => {
                        SocketOpResult::ReceivedTruncated {
                            copied,
                            full_len,
                            peer: Some(sockaddr_can(peer)),
                        }
                    }
                    Ok((n, _, peer)) => SocketOpResult::Received {
                        n,
                        peer: Some(sockaddr_can(peer)),
                    },
                    Err(e) => sock_err(e),
                }
            }
            SocketOp::GetSockName => SocketOpResult::Addr(sockaddr_can(sock.local_addr())),
            SocketOp::GetPeerName => match sock.peer_addr() {
                Ok(addr) => SocketOpResult::Addr(sockaddr_can(addr)),
                Err(e) => sock_err(e),
            },
            // `sock_no_listen` / `sock_no_accept` /
            // `sock_no_shutdown` in every PF_CAN proto_ops.
            SocketOp::Listen { .. } | SocketOp::Accept | SocketOp::Shutdown { .. } => {
                SocketOpResult::Err(SockError::NotSupported)
            }
            SocketOp::SetSockOpt { level, name, value } => {
                self.can_setsockopt(&sock, level, name, value)
            }
            SocketOp::GetSockOpt { level, name, buf } => {
                self.can_getsockopt(&sock, level, name, buf)
            }
        }
    }

    fn can_setsockopt(
        &self,
        sock: &CanSock,
        level: u32,
        name: u32,
        value: &[u8],
    ) -> SocketOpResult {
        if level == SOL_SOCKET {
            let result = self.handle_setsockopt(level, name, value);
            if matches!(result, SocketOpResult::Ok(_)) {
                let options = self.options.lock();
                sock.set_rcvbuf(options.rcvbuf as usize);
                sock.set_broadcast(options.broadcast);
            }
            return result;
        }
        let result = match (sock.protocol(), level) {
            (CAN_RAW, SOL_CAN_RAW) => self.can_raw_setsockopt(sock, name, value),
            (CAN_ISOTP, SOL_CAN_ISOTP) => self.can_isotp_setsockopt(sock, name, value),
            (CAN_J1939, SOL_CAN_J1939) => self.can_j1939_setsockopt(sock, name, value),
            // CAN_BCM has no SOL_CAN_BCM options.
            _ => Err(can::errno::ENOPROTOOPT),
        };
        match result {
            Ok(()) => SocketOpResult::Ok(0),
            Err(e) => sock_err(e),
        }
    }

    fn can_raw_setsockopt(&self, sock: &CanSock, name: u32, value: &[u8]) -> Result<(), i32> {
        match name {
            can::CAN_RAW_FILTER => sock.set_filters(value),
            can::CAN_RAW_ERR_FILTER => match read_int(value) {
                Some(mask) => sock.set_err_filter(mask as u32),
                None => Err(can::errno::EINVAL),
            },
            can::CAN_RAW_LOOPBACK
            | can::CAN_RAW_RECV_OWN_MSGS
            | can::CAN_RAW_FD_FRAMES
            | can::CAN_RAW_JOIN_FILTERS => match read_int(value) {
                Some(v) => sock.set_bool_option(name, v != 0),
                None => Err(can::errno::EINVAL),
            },
            _ => Err(can::errno::ENOPROTOOPT),
        }
    }

    fn can_isotp_setsockopt(&self, sock: &CanSock, name: u32, value: &[u8]) -> Result<(), i32> {
        match name {
            can::isotp::OPTS => {
                if value.len() != 12 {
                    return Err(can::errno::EINVAL);
                }
                sock.set_isotp_options(can::IsotpOptions {
                    flags: u32::from_ne_bytes([value[0], value[1], value[2], value[3]]),
                    frame_txtime: u32::from_ne_bytes([value[4], value[5], value[6], value[7]]),
                    ext_address: value[8],
                    txpad_content: value[9],
                    rxpad_content: value[10],
                    rx_ext_address: value[11],
                })
            }
            can::isotp::RECV_FC => {
                if value.len() != 3 {
                    return Err(can::errno::EINVAL);
                }
                sock.set_isotp_fc_options(can::IsotpFcOptions {
                    bs: value[0],
                    stmin: value[1],
                    wftmax: value[2],
                })
            }
            can::isotp::TX_STMIN | can::isotp::RX_STMIN => match value.try_into() {
                Ok(ns) => {
                    sock.set_isotp_stmin(name == can::isotp::TX_STMIN, u32::from_ne_bytes(ns))
                }
                Err(_) => Err(can::errno::EINVAL),
            },
            can::isotp::LL_OPTS => {
                if value.len() != 3 {
                    return Err(can::errno::EINVAL);
                }
                sock.set_isotp_ll_options(can::IsotpLlOptions {
                    mtu: value[0],
                    tx_dl: value[1],
                    tx_flags: value[2],
                })
            }
            _ => Err(can::errno::ENOPROTOOPT),
        }
    }

    fn can_j1939_setsockopt(&self, sock: &CanSock, name: u32, value: &[u8]) -> Result<(), i32> {
        match name {
            can::j1939::SO_FILTER => {
                if value.len() % can::j1939::FILTER_LEN != 0 {
                    return Err(can::errno::EINVAL);
                }
                let mut filters = Vec::new();
                for chunk in value.chunks_exact(can::j1939::FILTER_LEN) {
                    filters.push(can::J1939Filter {
                        name: u64::from_ne_bytes(
                            chunk[0..8].try_into().map_err(|_| can::errno::EINVAL)?,
                        ),
                        name_mask: u64::from_ne_bytes(
                            chunk[8..16].try_into().map_err(|_| can::errno::EINVAL)?,
                        ),
                        pgn: u32::from_ne_bytes(
                            chunk[16..20].try_into().map_err(|_| can::errno::EINVAL)?,
                        ),
                        pgn_mask: u32::from_ne_bytes(
                            chunk[20..24].try_into().map_err(|_| can::errno::EINVAL)?,
                        ),
                        addr: chunk[24],
                        addr_mask: chunk[25],
                    });
                }
                sock.set_j1939_filters(filters)
            }
            can::j1939::SO_PROMISC => match read_int(value) {
                Some(v) => sock.set_j1939_promisc(v != 0),
                None => Err(can::errno::EINVAL),
            },
            can::j1939::SO_SEND_PRIO => match read_int(value) {
                Some(prio) if (0..=can::j1939::PRIO_MAX as i32).contains(&prio) => {
                    // Priorities above the default (numerically
                    // below it) need CAP_NET_ADMIN in Linux.
                    if prio < can::j1939::PRIO_DEFAULT as i32
                        && !crate::handlers::capable(crate::handlers::CAP_NET_ADMIN)
                    {
                        return Err(can::errno::EPERM);
                    }
                    sock.set_j1939_prio(prio as u8)
                }
                _ => Err(can::errno::EINVAL),
            },
            can::j1939::SO_ERRQUEUE => match read_int(value) {
                Some(v) => sock.set_j1939_errqueue(v != 0),
                None => Err(can::errno::EINVAL),
            },
            _ => Err(can::errno::ENOPROTOOPT),
        }
    }

    fn can_getsockopt(
        &self,
        sock: &CanSock,
        level: u32,
        name: u32,
        buf: &mut [u8],
    ) -> SocketOpResult {
        if level == SOL_SOCKET {
            return self.handle_getsockopt(level, name, buf);
        }
        match (sock.protocol(), level) {
            (CAN_RAW, SOL_CAN_RAW) => self.can_raw_getsockopt(sock, name, buf),
            (CAN_ISOTP, SOL_CAN_ISOTP) => self.can_isotp_getsockopt(sock, name, buf),
            (CAN_J1939, SOL_CAN_J1939) => self.can_j1939_getsockopt(sock, name, buf),
            _ => SocketOpResult::Err(SockError::NoProtoOpt),
        }
    }

    fn can_raw_getsockopt(&self, sock: &CanSock, name: u32, buf: &mut [u8]) -> SocketOpResult {
        let options = sock.options();
        match name {
            can::CAN_RAW_FILTER => {
                let mut bytes = Vec::new();
                for filter in sock.filters() {
                    bytes.extend_from_slice(&filter.can_id.to_ne_bytes());
                    bytes.extend_from_slice(&filter.can_mask.to_ne_bytes());
                }
                put_bytes(buf, &bytes)
            }
            can::CAN_RAW_ERR_FILTER => put_int(buf, options.err_filter as i32),
            can::CAN_RAW_LOOPBACK => put_int(buf, i32::from(options.loopback)),
            can::CAN_RAW_RECV_OWN_MSGS => put_int(buf, i32::from(options.recv_own_msgs)),
            can::CAN_RAW_FD_FRAMES => put_int(buf, i32::from(options.fd_frames)),
            can::CAN_RAW_JOIN_FILTERS => put_int(buf, i32::from(options.join_filters)),
            _ => SocketOpResult::Err(SockError::NoProtoOpt),
        }
    }

    fn can_isotp_getsockopt(&self, sock: &CanSock, name: u32, buf: &mut [u8]) -> SocketOpResult {
        match name {
            can::isotp::OPTS => {
                let Some(opts) = sock.isotp_options() else {
                    return SocketOpResult::Err(SockError::NoProtoOpt);
                };
                let mut bytes = Vec::new();
                bytes.extend_from_slice(&opts.flags.to_ne_bytes());
                bytes.extend_from_slice(&opts.frame_txtime.to_ne_bytes());
                bytes.extend_from_slice(&[
                    opts.ext_address,
                    opts.txpad_content,
                    opts.rxpad_content,
                    opts.rx_ext_address,
                ]);
                put_bytes(buf, &bytes)
            }
            can::isotp::RECV_FC => {
                let Some(fc) = sock.isotp_fc_options() else {
                    return SocketOpResult::Err(SockError::NoProtoOpt);
                };
                put_bytes(buf, &[fc.bs, fc.stmin, fc.wftmax])
            }
            can::isotp::TX_STMIN | can::isotp::RX_STMIN => {
                let Some((tx_ns, rx_ns)) = sock.isotp_stmin() else {
                    return SocketOpResult::Err(SockError::NoProtoOpt);
                };
                put_int(
                    buf,
                    if name == can::isotp::TX_STMIN {
                        tx_ns as i32
                    } else {
                        rx_ns as i32
                    },
                )
            }
            can::isotp::LL_OPTS => {
                let Some(ll) = sock.isotp_ll_options() else {
                    return SocketOpResult::Err(SockError::NoProtoOpt);
                };
                put_bytes(buf, &[ll.mtu, ll.tx_dl, ll.tx_flags])
            }
            _ => SocketOpResult::Err(SockError::NoProtoOpt),
        }
    }

    fn can_j1939_getsockopt(&self, sock: &CanSock, name: u32, buf: &mut [u8]) -> SocketOpResult {
        match name {
            can::j1939::SO_FILTER => {
                let Some(filters) = sock.j1939_filters() else {
                    return SocketOpResult::Err(SockError::NoProtoOpt);
                };
                let mut bytes = Vec::new();
                for filter in filters {
                    bytes.extend_from_slice(&filter.name.to_ne_bytes());
                    bytes.extend_from_slice(&filter.name_mask.to_ne_bytes());
                    bytes.extend_from_slice(&filter.pgn.to_ne_bytes());
                    bytes.extend_from_slice(&filter.pgn_mask.to_ne_bytes());
                    bytes.extend_from_slice(&[filter.addr, filter.addr_mask]);
                    bytes.resize(bytes.len() + 6, 0);
                }
                put_bytes(buf, &bytes)
            }
            can::j1939::SO_PROMISC => match sock.j1939_promisc() {
                Some(v) => put_int(buf, i32::from(v)),
                None => SocketOpResult::Err(SockError::NoProtoOpt),
            },
            can::j1939::SO_SEND_PRIO => match sock.j1939_prio() {
                Some(v) => put_int(buf, v as i32),
                None => SocketOpResult::Err(SockError::NoProtoOpt),
            },
            can::j1939::SO_ERRQUEUE => match sock.j1939_errqueue() {
                Some(v) => put_int(buf, i32::from(v)),
                None => SocketOpResult::Err(SockError::NoProtoOpt),
            },
            _ => SocketOpResult::Err(SockError::NoProtoOpt),
        }
    }

    /// `isotp_release`: "best-effort: wait for a running pdu to
    /// finish", until a signal comes.
    pub(super) fn finish_can_sending(&self) {
        if let Some(sock) = self.can_sock().filter(|sock| sock.is_isotp_sending()) {
            let _ = wait_interruptible(sock.isotp_idle());
        }
    }

    /// Protocol release.
    pub(super) fn release_can(&self) {
        if let Some(sock) = self.can_sock() {
            sock.release();
        }
    }
}
