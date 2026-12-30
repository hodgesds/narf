// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.
// Related Linux source: fs/splice.c (splice_to_socket, direct_file_splice_eof), net/socket.c
// (sock_splice_eof), net/ipv4/af_inet.c (inet_splice_eof), net/ipv4/tcp.c (tcp_splice_eof),
// net/ipv4/udp.c (udp_splice_eof), net/ipv6/af_inet6.c (inet6_dgram_ops) of v7.4.

//! A socket as the output of write(2), sendfile(2) and splice(2).

use super::*;

impl SocketFile {
    /// Send `buf` with the flags `flags`, for a call that knows the socket as a file.
    pub(super) fn send_from_file(
        self: &Arc<Self>,
        buf: &[u8],
        flags: u32,
    ) -> Result<usize, FsError> {
        match self.dispatch_op(SocketOp::Send {
            buf,
            flags,
            addr: None,
        }) {
            SocketOpResult::Ok(n) => Ok(n as usize),
            SocketOpResult::Err(SockError::WouldBlock) => Err(FsError::WouldBlock),
            SocketOpResult::Err(SockError::Pipe) => Err(FsError::BrokenPipe),
            SocketOpResult::Err(e) if e.is_reset() => Err(FsError::ConnectionReset),
            SocketOpResult::Err(SockError::PermDenied) => Err(FsError::OperationNotPermitted),
            SocketOpResult::Err(SockError::MsgSize) => Err(FsError::MessageTooLong),
            _ => Err(FsError::Unsupported),
        }
    }

    /// One message of `splice_to_socket`, with MSG_MORE if `more`.
    pub(crate) fn splice_send(self: &Arc<Self>, buf: &[u8], more: bool) -> Result<usize, FsError> {
        self.send_from_file(buf, if more { MSG_MORE } else { 0 })
    }

    /// `sock_splice_eof`: the last message said that more follows, but the file has ended.
    /// UDP over IPv6 has no such operation, so that its datagram waits for the next send.
    pub(crate) fn splice_eof(self: &Arc<Self>) {
        match (self.domain, self.kind, self.protocol) {
            (AF_INET, SOCK_DGRAM, 0 | IPPROTO_UDP) => {
                if !self.options.lock().ext.udp_cork {
                    self.udp_cork_flush();
                }
            }
            (AF_INET | AF_INET6, SOCK_STREAM, 0 | IPPROTO_TCP) => {
                if self.ktls_splice_eof() {
                    return;
                }
                if let Some(id) = self.kernel_tcb_id() {
                    narf_net::tcp_stack::push_pending(id);
                } else if let Some(end) = self.end_within_host() {
                    end.no_more();
                }
            }
            _ => {}
        }
    }
}
