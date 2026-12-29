// SPDX-License-Identifier: GPL-2.0-only
// SPDX-FileCopyrightText: NARF contributors
// Linux sources for portions of this file:
// - net/ipv4/tcp_ulp.c (GPL-2.0-only)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.3-rc4/net/ipv4/tcp_ulp.c
//   Original authors: Mellanox Technologies, Dave Watson
//   tcp_set_ulp lookup and attach errnos.
// - net/xfrm/espintcp.c (GPL-2.0)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.3-rc4/net/xfrm/espintcp.c
//   Original authors: none named in the Linux source file header at v7.3-rc4 — see history: https://github.com/torvalds/linux/commits/v7.3-rc4/net/xfrm/espintcp.c
//   espintcp_init_sk, espintcp_recvmsg, espintcp_sendmsg, espintcp_poll, espintcp_close.
// Modified for NARF. Attribution updated 2026-12-16.
// Linux kernel credits: see LICENSES.md.

//! `TCP_ULP` upper-layer protocols in a small registry (`tcp_ulp.c`'s
//! `tcp_ulp_list`): each entry says whether it owns a socket and how to
//! attach it, handle its data path and let it go. `"espintcp"` (RFC 8229,
//! [`narf_net::xfrm::espintcp`]) is the one registered here; `"tls"`
//! keeps its own path in `ktls.rs` and can move into [`ULPS`].
//!
//! `setsockopt(IPPROTO_TCP, TCP_ULP, name)` with a registered name attaches
//! it (`-EEXIST` when the socket has a ULP, kTLS included); other names go
//! on to the kTLS hook, which knows `"tls"` and answers `-ENOENT` for the
//! rest. `getsockopt(TCP_ULP)` reports the attached one's name.
//!
//! `espintcp` deviations: the socket must already be a kernel-TCP
//! connection (`-ENOTCONN` before `connect` / `accept`, where Linux
//! accepts the ULP early; a listener is `-ENOTCONN` as in Linux), and an
//! in-process loopback connection, which has no TCP stream, cannot take
//! it (`-EOPNOTSUPP`).

use super::*;

/// `TCP_ULP_NAME_MAX`.
const ULP_NAME_MAX: usize = 16;
const MSG_DONTWAIT_: u32 = 0x40;

/// One upper-layer protocol (`struct tcp_ulp_ops`).
pub(super) struct UlpOps {
    pub name: &'static str,
    /// Whether the protocol owns the socket's data path.
    pub attached: fn(&SocketFile) -> bool,
    /// `init`: attach to the socket.
    pub init: fn(&SocketFile) -> Result<(), SockError>,
    /// The socket's operations while attached; `Err` hands the op back.
    pub dispatch: for<'a> fn(&SocketFile, SocketOp<'a>) -> Result<SocketOpResult, SocketOp<'a>>,
    /// `release`: the socket is closing.
    pub release: fn(&SocketFile),
}

/// The registered protocols besides `"tls"`.
pub(super) static ULPS: &[UlpOps] = &[UlpOps {
    name: "espintcp",
    attached: espintcp_attached,
    init: espintcp_init,
    dispatch: espintcp_dispatch,
    release: espintcp_release,
}];

/// `tcp_get_available_ulp`: the names for `TCP_ULP`, `net.ipv4.tcp_available_ulp`.
pub(crate) fn available_ulps() -> String {
    ULPS.iter()
        .map(|ulp| ulp.name)
        .chain(["tls"])
        .collect::<Vec<_>>()
        .join(" ")
}

impl SocketFile {
    fn ulp_attached(&self) -> Option<&'static UlpOps> {
        ULPS.iter().find(|u| (u.attached)(self))
    }

    /// The kernel-TCP connection a ULP of [`ULPS`] reads and writes, which
    /// the syscall fast paths must leave alone.
    pub(crate) fn ulp_owns_stream(&self) -> bool {
        self.ulp_attached().is_some()
    }

    /// `icsk->icsk_ulp_ops`, kTLS included.
    pub(super) fn has_ulp(&self) -> bool {
        let tls = matches!(
            self.ktls_getsockopt(IPPROTO_TCP, TCP_ULP, &mut [0u8; ULP_NAME_MAX]),
            Some(SocketOpResult::OptValue { n }) if n > 0
        );
        tls || self.ulp_attached().is_some()
    }

    /// `setsockopt(IPPROTO_TCP, TCP_ULP)` for a registered name. `None`:
    /// not one of ours.
    pub(super) fn ulp_setsockopt(
        &self,
        level: u32,
        name: u32,
        value: &[u8],
    ) -> Option<SocketOpResult> {
        let inet_stream = matches!(self.domain, AF_INET | AF_INET6) && self.kind == SOCK_STREAM;
        if level != IPPROTO_TCP || name != TCP_ULP || !inet_stream || value.is_empty() {
            return None;
        }
        let raw = &value[..value.len().min(ULP_NAME_MAX - 1)];
        let want = raw.split(|&b| b == 0).next().unwrap_or(&[]);
        let Some(ops) = ULPS.iter().find(|u| u.name.as_bytes() == want) else {
            // `"tls"` (`ktls.rs`) on a socket one of ours owns.
            return (want == b"tls" && self.ulp_attached().is_some()).then(|| {
                SocketOpResult::Err(SockError::from_stack(narf_lib::errno::EEXIST as i32))
            });
        };
        // `__tcp_set_ulp`: one ULP per socket.
        if self.has_ulp() {
            return Some(SocketOpResult::Err(SockError::from_stack(
                narf_lib::errno::EEXIST as i32,
            )));
        }
        Some(match (ops.init)(self) {
            Ok(()) => SocketOpResult::Ok(0),
            Err(e) => SocketOpResult::Err(e),
        })
    }

    /// `getsockopt(IPPROTO_TCP, TCP_ULP)` while a registered ULP is
    /// attached: its NUL-padded name.
    pub(super) fn ulp_getsockopt(
        &self,
        level: u32,
        name: u32,
        buf: &mut [u8],
    ) -> Option<SocketOpResult> {
        if level != IPPROTO_TCP || name != TCP_ULP {
            return None;
        }
        let ops = self.ulp_attached()?;
        let mut v = [0u8; ULP_NAME_MAX];
        v[..ops.name.len()].copy_from_slice(ops.name.as_bytes());
        let n = buf.len().min(ULP_NAME_MAX);
        buf[..n].copy_from_slice(&v[..n]);
        Some(SocketOpResult::OptValue { n })
    }

    /// The attached ULP's data path.
    pub(super) fn ulp_dispatch<'a>(
        &self,
        op: SocketOp<'a>,
    ) -> Result<SocketOpResult, SocketOp<'a>> {
        match self.ulp_attached() {
            Some(ops) => (ops.dispatch)(self, op),
            None => Err(op),
        }
    }

    /// Socket close.
    pub(super) fn ulp_release(&self) {
        if let Some(ops) = self.ulp_attached() {
            (ops.release)(self);
        }
    }

    fn wired_tcb(&self) -> Result<u32, SockError> {
        match &*self.state.lock() {
            SocketState::InetWired { tcb_id, .. } | SocketState::Inet6Wired { tcb_id, .. } => {
                Ok(*tcb_id)
            }
            SocketState::InetConnected { .. } | SocketState::Inet6Connected { .. } => {
                Err(SockError::NotSupported)
            }
            // A listener too, as `__tcp_set_ulp` refuses a ULP without
            // `clone` on one.
            _ => Err(SockError::NotConnected),
        }
    }
}

// ── espintcp ────────────────────────────────────────────────────────────

fn espintcp_attached(s: &SocketFile) -> bool {
    narf_net::xfrm::espintcp::any()
        && s.kernel_tcb_id()
            .is_some_and(narf_net::xfrm::espintcp::attached)
}

/// `espintcp_init_sk`.
fn espintcp_init(s: &SocketFile) -> Result<(), SockError> {
    // `espintcp_init_sk`: sockmap is not compatible with espintcp.
    if s.psock().is_some() {
        return Err(SockError::from_stack(narf_lib::errno::EBUSY as i32));
    }
    let tcb = s.wired_tcb()?;
    narf_net::xfrm::espintcp::attach(s.net_ns_id(), tcb).map_err(SockError::from_stack)
}

/// `espintcp_recvmsg` / `espintcp_sendmsg`; the rest is TCP's.
fn espintcp_dispatch<'a>(s: &SocketFile, op: SocketOp<'a>) -> Result<SocketOpResult, SocketOp<'a>> {
    use narf_net::xfrm::espintcp as e;
    let Some(tcb) = s.kernel_tcb_id() else {
        return Err(op);
    };
    match op {
        SocketOp::Recv { buf, flags } => Ok(match e::recv(tcb, buf, flags) {
            Ok((copied, full)) if copied < full => SocketOpResult::ReceivedTruncated {
                copied,
                full_len: full,
                peer: None,
            },
            Ok((n, _)) => SocketOpResult::Received { n, peer: None },
            Err(err) if err == narf_lib::errno::EAGAIN as i32 => {
                SocketOpResult::Err(SockError::WouldBlock)
            }
            Err(err) => SocketOpResult::Err(SockError::from_stack(err)),
        }),
        SocketOp::Send { buf, flags, .. } => {
            // Only `MSG_DONTWAIT`; a blocking sender parks on `EAGAIN` and
            // retries when the pending message is out.
            if flags & !MSG_DONTWAIT_ != 0 {
                return Ok(SocketOpResult::Err(SockError::NotSupported));
            }
            Ok(match e::send(tcb, buf, MSG_DONTWAIT_) {
                Ok(n) => SocketOpResult::Ok(n as u64),
                Err(err) if err == narf_lib::errno::EAGAIN as i32 => {
                    SocketOpResult::Err(SockError::WouldBlock)
                }
                Err(err) => SocketOpResult::Err(SockError::from_stack(err)),
            })
        }
        other => Err(other),
    }
}

/// `espintcp_close`.
fn espintcp_release(s: &SocketFile) {
    if let Some(tcb) = s.kernel_tcb_id() {
        narf_net::xfrm::espintcp::detach(tcb);
    }
}
