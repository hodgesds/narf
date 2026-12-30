// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Related Linux source (v7.3-rc4): net/key/af_key.c (pfkey_ops,
// pfkey_create, pfkey_sendmsg, pfkey_recvmsg), net/core/sock.c
// (sock_no_*), net/socket.c (do_sock_setsockopt / do_sock_getsockopt).
// Linux kernel credits: see LICENSES.md.

//! `AF_KEY` sockets: the `pfkey_ops` proto_ops of Linux
//! `net/key/af_key.c` over the PF_KEY v2 engine in `narf_net::key`.
//!
//! `validate_socket_create` has already applied `pfkey_create`'s checks
//! (`CAP_NET_ADMIN` over the network namespace, `SOCK_RAW`, `PF_KEY_V2`).
//! What crosses the syscall boundary here is small: `sendmsg` and
//! `recvmsg` (no addresses, no ancillary data), `SOL_SOCKET` options,
//! and `-EOPNOTSUPP` for every `sock_no_*` operation and for any other
//! option level (`pfkey_ops` has no `setsockopt` / `getsockopt`).

use super::*;

use narf_net::key::PfkeySock;

/// `AF_KEY` / `PF_KEY`.
pub const AF_KEY: u16 = 15;
/// `PF_KEY_V2`, the only protocol `pfkey_create` accepts.
pub const PF_KEY_V2: u32 = 2;

impl SocketFile {
    /// `pfkey_create` past `validate_socket_create`'s checks: join the
    /// creator's network namespace's PF_KEY table.
    pub(crate) fn init_pfkey(&self) {
        let (rcvbuf, sndbuf) = {
            let o = self.options.lock();
            (o.rcvbuf as usize, o.sndbuf as usize)
        };
        let sock = PfkeySock::create(self.net_ns_id(), rcvbuf, sndbuf);
        *self.state.lock() = SocketState::Key { sock };
    }

    fn pfkey_sock(&self) -> Option<Arc<PfkeySock>> {
        match &*self.state.lock() {
            SocketState::Key { sock } => Some(sock.clone()),
            _ => None,
        }
    }

    /// `pfkey_ops`.
    pub(super) fn dispatch_pfkey(self: &TcbArc<Self>, op: SocketOp<'_>) -> SocketOpResult {
        let Some(sock) = self.pfkey_sock() else {
            return SocketOpResult::Err(SockError::BadFd);
        };
        match op {
            // `pfkey_sendmsg`: a destination address is ignored.
            SocketOp::Send { buf, flags, .. } => match sock.sendmsg(buf, flags) {
                Ok(n) => SocketOpResult::Ok(n as u64),
                Err(e) => SocketOpResult::Err(SockError::from_stack(e)),
            },
            // `pfkey_recvmsg`: no source address (`msg_namelen = 0`).
            SocketOp::Recv { buf, flags } => match sock.recv(buf, flags) {
                Ok((copied, full_len)) if copied < full_len => SocketOpResult::ReceivedTruncated {
                    copied,
                    full_len,
                    peer: None,
                },
                Ok((n, _)) => SocketOpResult::Received { n, peer: None },
                Err(e) => SocketOpResult::Err(SockError::from_stack(e)),
            },
            SocketOp::SetSockOpt { level, name, value } if level == SOL_SOCKET => {
                let result = self.handle_setsockopt(level, name, value);
                if matches!(result, SocketOpResult::Ok(_)) {
                    let o = self.options.lock();
                    sock.set_bufs(o.rcvbuf as usize, o.sndbuf as usize);
                }
                result
            }
            SocketOp::GetSockOpt { level, name, buf } if level == SOL_SOCKET => {
                self.handle_getsockopt(level, name, buf)
            }
            // `sock_no_bind` / `connect` / `accept` / `getname` / `listen` /
            // `shutdown`, and no `setsockopt` / `getsockopt` below
            // `SOL_SOCKET`.
            SocketOp::Bind { .. }
            | SocketOp::Connect { .. }
            | SocketOp::Accept
            | SocketOp::Listen { .. }
            | SocketOp::Shutdown { .. }
            | SocketOp::GetSockName
            | SocketOp::GetPeerName
            | SocketOp::SetSockOpt { .. }
            | SocketOp::GetSockOpt { .. } => SocketOpResult::Err(SockError::NotSupported),
        }
    }

    /// `pfkey_release`.
    pub(super) fn release_pfkey(&self) {
        if let Some(sock) = self.pfkey_sock() {
            sock.release();
        }
    }
}
