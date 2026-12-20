// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux sources for portions of this file:
// - net/can/af_can.c (GPL-2.0-or-later): can_create protocol
//   selection, can_getname.
// - net/can/raw.c (GPL-2.0-or-later): raw_bind, raw_sendmsg,
//   raw_recvmsg, raw_setsockopt / raw_getsockopt.
// - include/uapi/linux/can.h, include/uapi/linux/can/raw.h
//   (GPL-2.0-or-later with Linux-syscall-note): sockaddr_can,
//   SOL_CAN_RAW option numbering.
// Modified for NARF. Attribution updated 2026-12-19.
// Linux kernel credits: see LICENSES.md.

//! `PF_CAN` / `CAN_RAW` sockets: the `raw_ops` proto_ops of
//! Linux `net/can/raw.c` over the CAN framework in
//! `narf_net::can` (issue #1060).
//!
//! `validate_socket_create` has already applied `can_create`'s
//! checks (protocol `CAN_RAW`, `SOCK_RAW`). What crosses the
//! syscall boundary here: `bind` to a `sockaddr_can` ifindex
//! (0 = all devices), frame-sized `sendmsg`/`recvmsg`
//! (`struct can_frame` 16 bytes, `struct canfd_frame` 72),
//! `SOL_CAN_RAW` options (filters, error filter, loopback,
//! receive-own, FD frames, join-filters), `SOL_SOCKET`
//! options, and `-EOPNOTSUPP` for the `sock_no_*` operations.

use super::*;

use narf_net::can::{self, CanSock};

/// `AF_CAN` / `PF_CAN`.
pub const AF_CAN: u16 = can::AF_CAN;
/// `CAN_RAW`, the only PF_CAN protocol implemented.
pub const CAN_RAW: u32 = can::CAN_RAW;
/// `CAN_NPROTO`: protocol numbers at or above this are
/// `-EINVAL` in `can_create`; below it, unimplemented
/// protocols (BCM, ISOTP, J1939, …) are `-EPROTONOSUPPORT`.
pub const CAN_NPROTO: i32 = 8;
/// `SOL_CAN_RAW`.
pub const SOL_CAN_RAW: u32 = can::SOL_CAN_RAW;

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

/// `sockaddr_can` for `ifindex`: family, ifindex, and the
/// rx/tx identifier fields raw sockets report as zero.
fn sockaddr_can(ifindex: u32) -> SockAddr {
    let mut body = alloc::vec![0u8; can::SOCKADDR_CAN_LEN - 2];
    body[0..4].copy_from_slice(&(ifindex as i32).to_ne_bytes());
    SockAddr {
        family: AF_CAN,
        body,
    }
}

/// Parse a bind/send address: `raw_bind` requires the full
/// `sockaddr_can` and the `AF_CAN` family.
fn parse_sockaddr_can(addr: &SockAddr) -> Result<u32, SocketOpResult> {
    if 2 + addr.body.len() < can::SOCKADDR_CAN_LEN || addr.family != AF_CAN {
        return Err(SocketOpResult::Err(SockError::InvalidArg));
    }
    let ifindex = i32::from_ne_bytes([addr.body[0], addr.body[1], addr.body[2], addr.body[3]]);
    if ifindex < 0 {
        return Err(SocketOpResult::Err(SockError::InvalidArg));
    }
    Ok(ifindex as u32)
}

impl SocketFile {
    /// `raw_create` past `validate_socket_create`'s checks:
    /// join the framework's socket fan-out in this socket's
    /// network namespace.
    pub(crate) fn init_can(&self) {
        let rcvbuf = self.options.lock().rcvbuf as usize;
        let sock = CanSock::create(self.net_ns_id(), rcvbuf);
        *self.state.lock() = SocketState::Can { sock };
    }

    fn can_sock(&self) -> Option<Arc<CanSock>> {
        match &*self.state.lock() {
            SocketState::Can { sock } => Some(sock.clone()),
            _ => None,
        }
    }

    /// `raw_ops`.
    pub(super) fn dispatch_can(self: &Arc<Self>, op: SocketOp<'_>) -> SocketOpResult {
        let Some(sock) = self.can_sock() else {
            return SocketOpResult::Err(SockError::BadFd);
        };
        match op {
            SocketOp::Bind { addr } => {
                let ifindex = match parse_sockaddr_can(&addr) {
                    Ok(ifindex) => ifindex,
                    Err(result) => return result,
                };
                match sock.bind(ifindex) {
                    Ok(()) => SocketOpResult::Ok(0),
                    Err(e) => sock_err(e),
                }
            }
            SocketOp::Send { buf, addr, .. } => {
                let addr_ifindex = match addr {
                    Some(addr) => match parse_sockaddr_can(&addr) {
                        Ok(ifindex) => Some(ifindex),
                        Err(result) => return result,
                    },
                    None => None,
                };
                match sock.send(buf, addr_ifindex) {
                    Ok(n) => SocketOpResult::Ok(n as u64),
                    Err(e) => sock_err(e),
                }
            }
            SocketOp::Recv { buf, flags } => {
                const MSG_PEEK: u32 = 0x02;
                match sock.recv(buf, flags & MSG_PEEK != 0) {
                    Ok((copied, full_len, ifindex)) if copied < full_len => {
                        SocketOpResult::ReceivedTruncated {
                            copied,
                            full_len,
                            peer: Some(sockaddr_can(ifindex)),
                        }
                    }
                    Ok((n, _, ifindex)) => SocketOpResult::Received {
                        n,
                        peer: Some(sockaddr_can(ifindex)),
                    },
                    Err(e) => sock_err(e),
                }
            }
            SocketOp::GetSockName => SocketOpResult::Addr(sockaddr_can(sock.bound_ifindex())),
            // `sock_no_connect` / `sock_no_listen` /
            // `sock_no_accept` / `sock_no_shutdown` /
            // `sock_no_getpeername` (raw_ops).
            SocketOp::Connect { .. }
            | SocketOp::Listen { .. }
            | SocketOp::Accept
            | SocketOp::Shutdown { .. }
            | SocketOp::GetPeerName => SocketOpResult::Err(SockError::NotSupported),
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
                sock.set_rcvbuf(self.options.lock().rcvbuf as usize);
            }
            return result;
        }
        if level != SOL_CAN_RAW {
            return SocketOpResult::Err(SockError::NoProtoOpt);
        }
        let result = match name {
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
        };
        match result {
            Ok(()) => SocketOpResult::Ok(0),
            Err(e) => sock_err(e),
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
        if level != SOL_CAN_RAW {
            return SocketOpResult::Err(SockError::NoProtoOpt);
        }
        let options = sock.options();
        match name {
            can::CAN_RAW_FILTER => {
                let mut bytes = Vec::new();
                for filter in sock.filters() {
                    bytes.extend_from_slice(&filter.can_id.to_ne_bytes());
                    bytes.extend_from_slice(&filter.can_mask.to_ne_bytes());
                }
                let n = buf.len().min(bytes.len());
                buf[..n].copy_from_slice(&bytes[..n]);
                SocketOpResult::OptValue { n }
            }
            can::CAN_RAW_ERR_FILTER => put_int(buf, options.err_filter as i32),
            can::CAN_RAW_LOOPBACK => put_int(buf, i32::from(options.loopback)),
            can::CAN_RAW_RECV_OWN_MSGS => put_int(buf, i32::from(options.recv_own_msgs)),
            can::CAN_RAW_FD_FRAMES => put_int(buf, i32::from(options.fd_frames)),
            can::CAN_RAW_JOIN_FILTERS => put_int(buf, i32::from(options.join_filters)),
            _ => SocketOpResult::Err(SockError::NoProtoOpt),
        }
    }

    /// `raw_release`.
    pub(super) fn release_can(&self) {
        if let Some(sock) = self.can_sock() {
            sock.release();
        }
    }
}
