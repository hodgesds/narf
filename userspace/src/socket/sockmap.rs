// SPDX-License-Identifier: GPL-2.0-only
// SPDX-FileCopyrightText: NARF contributors
// Copyright (c) 2017 - 2018 Covalent IO, Inc. http://covalent.io
// Linux sources for portions of this file:
// - net/core/sock_map.c (GPL-2.0)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.3-rc4/net/core/sock_map.c
//   Original authors: Covalent IO, Inc.
//   sock_map_sk_is_suitable / sock_map_sk_state_allowed admission rules,
//   sock_map_close removing a closing socket from its maps.
// - net/core/skmsg.c (GPL-2.0)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.3-rc4/net/core/skmsg.c
//   Original authors: Covalent IO, Inc.
//   sk_psock_init's refusal of a socket with an upper-layer protocol.
// - net/ipv4/tcp_bpf.c (GPL-2.0)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.3-rc4/net/ipv4/tcp_bpf.c
//   Original authors: Covalent IO, Inc.
//   tcp_bpf_sendmsg as the send path of a socket with an SK_MSG verdict.
// Related Linux source (v7.3-rc4): include/linux/skmsg.h,
// Documentation/bpf/map_sockmap.rst.
// Modified for NARF (Rust rewrite). Attribution updated 2026-12-16.
// Linux kernel credits: see LICENSES.md.

//! A socket's side of sockmap: its psock and the hooks that hand its traffic
//! to it (`narf_net::skmsg`).
//!
//! * **Admission** ([`SocketFile::psock_for_map`]): an AF_INET / AF_INET6
//!   TCP socket that is ESTABLISHED or LISTENing, with no upper-layer
//!   protocol, gets one psock however many maps hold it.
//! * **ULPs**: TLS and sockmap exclude each other as in Linux v7.3. A socket
//!   with `TCP_ULP "tls"` or `"espintcp"` cannot get a psock (`EINVAL`); a
//!   socket with a psock cannot configure `TLS_TX` / `TLS_RX` or take a TLS
//!   receive (`EINVAL`, `ktls.rs`) nor take `"espintcp"` (`EBUSY`,
//!   `ulp.rs`).
//! * **Send**: [`SocketFile::sockmap_dispatch`] runs each send through the
//!   SK_MSG verdict (`tcp_bpf_sendmsg`). What the verdict passes goes out the
//!   ordinary way; the syscall fast paths that write TCP directly are closed
//!   to such a socket ([`SocketFile::tcp_fast_path_id`]).
//! * **Receive**, loopback TCP: the bytes a peer writes for this socket go to
//!   its psock instead of its receive ring while it has a receive verdict
//!   ([`RingPsock`]), and what the verdict passes is written into that ring,
//!   so `recv`, `poll` and every reader see it as ordinary received data.
//!   The peer's end of stream is reported after the last of it.
//! * **Receive**, kernel TCP: `narf_net::tcp_bpf` takes the connection's
//!   received stream as segments arrive, and holds what the verdict passes
//!   or another socket redirects here until this socket reads it.
//! * **End of the connection** (`sock_map_unhash`): a connection that
//!   reaches TCP_CLOSE or TIME-WAIT, by reset, by both ends' FINs or by
//!   `connect(AF_UNSPEC)`, and a listener that is shut down, leave every
//!   map; so does a socket that is closed (`sock_map_close`).
//!
//! // LINUX-GAP: UDP, AF_UNIX and vsock sockets cannot be added to a map
//! (`EOPNOTSUPP`).

use super::*;
use alloc::sync::Weak;
use narf_net::skmsg::{self, Psock, PsockSocket, SkMeta};

/// `EINVAL`.
const EINVAL: i32 = 22;
/// `EOPNOTSUPP`.
const EOPNOTSUPP: i32 = 95;

/// The psock of a socket in some sockmap or sockhash.
pub(crate) struct PsockSlot {
    /// Fast path: a psock is attached.
    on: AtomicBool,
    psock: IrqSafeSpinLock<Option<Arc<Psock>>>,
}

impl PsockSlot {
    pub(crate) const fn new() -> Self {
        Self {
            on: AtomicBool::new(false),
            psock: IrqSafeSpinLock::new(None),
        }
    }

    fn get(&self) -> Option<Arc<Psock>> {
        if !self.on.load(Ordering::Acquire) {
            return None;
        }
        self.psock.lock().clone()
    }
}

/// The psocks a loopback stream ring feeds: the psock of the socket reading
/// it, while that socket has a receive verdict, and the psock of the socket
/// writing it, whose backlog waits for room in it.
#[derive(Debug)]
pub(crate) struct RingPsock {
    /// Fast path: `rx` is set.
    hooked: AtomicBool,
    rx: IrqSafeSpinLock<Option<Weak<Psock>>>,
    /// Fast path: `writer` is set.
    writer_on: AtomicBool,
    writer: IrqSafeSpinLock<Option<Weak<Psock>>>,
    /// The writing end has sent its FIN (`shutdown(SHUT_WR)` or close). With
    /// the FIN of the ring in the other direction, both ends are past
    /// TCP_ESTABLISHED for good.
    fin: AtomicBool,
}

impl RingPsock {
    pub(crate) const fn new() -> Self {
        Self {
            hooked: AtomicBool::new(false),
            rx: IrqSafeSpinLock::new(None),
            writer_on: AtomicBool::new(false),
            writer: IrqSafeSpinLock::new(None),
            fin: AtomicBool::new(false),
        }
    }

    /// Whether the writing end has sent its FIN, or either end an RST.
    pub(super) fn fin(&self) -> bool {
        self.fin.load(Ordering::SeqCst)
    }

    /// The psock that takes the bytes written into this ring, if any.
    fn rx_psock(&self) -> Option<Arc<Psock>> {
        if !self.hooked.load(Ordering::Acquire) {
            return None;
        }
        self.rx.lock().as_ref().and_then(Weak::upgrade)
    }

    /// Whether the reading socket's psock still has bytes that may be for
    /// its reader. A FIN in this ring came after them, so it counts only
    /// once they are gone; the psock then says so
    /// ([`PsockSocket::psock_rx_progress`]).
    pub(super) fn eof_held(&self) -> bool {
        self.rx_psock().is_some_and(|p| p.rx_pending())
    }

    /// Whether a write into this ring would be taken, with a sockmap verdict
    /// at its reading end: the bytes then go to the reader's psock, whatever
    /// room the ring has. `None` without one. When there is no room the psock
    /// says so once there is ([`PsockSocket::psock_rx_progress`]).
    pub(super) fn has_space(&self) -> Option<bool> {
        self.rx_psock()
            .filter(|p| p.rx_on())
            .map(|p| p.rx_room(1) != 0)
    }

    fn set_rx(&self, psock: &Arc<Psock>) {
        let mut g = self.rx.lock();
        *g = Some(Arc::downgrade(psock));
        self.hooked.store(true, Ordering::Release);
    }

    /// Clear the receive hook if it is `psock`'s, and say whether it was.
    fn clear_rx(&self, psock: *const Psock) -> bool {
        let mut g = self.rx.lock();
        let own = g.as_ref().is_some_and(|w| w.as_ptr() == psock);
        if own {
            *g = None;
            self.hooked.store(false, Ordering::Release);
        }
        own
    }

    fn writer_psock(&self) -> Option<Arc<Psock>> {
        if !self.writer_on.load(Ordering::Acquire) {
            return None;
        }
        self.writer.lock().as_ref().and_then(Weak::upgrade)
    }

    fn set_writer(&self, psock: &Arc<Psock>) {
        *self.writer.lock() = Some(Arc::downgrade(psock));
        self.writer_on.store(true, Ordering::Release);
    }

    fn clear_writer(&self, psock: *const Psock) {
        let mut g = self.writer.lock();
        if g.as_ref().is_some_and(|w| w.as_ptr() == psock) {
            *g = None;
            self.writer_on.store(false, Ordering::Release);
        }
    }
}

impl SocketFile {
    /// This socket's psock, while some map holds it.
    pub(crate) fn psock(&self) -> Option<Arc<Psock>> {
        self.psock.get()
    }

    /// The kernel-TCP connection id for the syscall fast paths that read and
    /// write TCP directly: `None` once TLS or a psock owns the data path, so
    /// those syscalls go through `dispatch_op` and its hooks.
    pub(crate) fn tcp_fast_path_id(&self) -> Option<u32> {
        if self.psock.on.load(Ordering::Acquire) {
            return None;
        }
        self.kernel_tcb_stream_id()
    }

    /// The loopback rings of a connected stream socket: `(rx, tx)`.
    pub(super) fn loopback_rings(&self) -> Option<(Arc<RingBuf>, Arc<RingBuf>)> {
        match &*self.state.lock() {
            SocketState::InetConnected { rx, tx, .. }
            | SocketState::Inet6Connected { rx, tx, .. } => Some((rx.clone(), tx.clone())),
            _ => None,
        }
    }

    /// `sock_map_sk_state_allowed` for TCP: `(established, listening)`.
    fn psock_tcp_state(&self) -> (bool, bool) {
        let wired = match &*self.state.lock() {
            SocketState::InetConnected { tx, rx, .. }
            | SocketState::Inet6Connected { tx, rx, .. } => {
                return (!rx.is_closed() && !tx.is_closed(), false);
            }
            SocketState::InetListener { listening, .. }
            | SocketState::Inet6Listener { listening, .. } => return (false, *listening),
            SocketState::InetWired { tcb_id, .. } | SocketState::Inet6Wired { tcb_id, .. } => {
                *tcb_id
            }
            _ => return (false, false),
        };
        let est = narf_net::tcp_stack::lookup_tcb(wired)
            .is_some_and(|t| t.lock().state == narf_net::tcp_stack::TcpState::Established);
        (est, false)
    }

    /// `inet_csk_has_ulp`: an upper-layer protocol (`TCP_ULP`) is attached,
    /// `"tls"` (`ktls.rs`) or one of `ulp.rs`'s (`"espintcp"`).
    fn psock_has_ulp(&self) -> bool {
        let mut name = [0u8; 16];
        let tls = matches!(
            self.ktls_getsockopt(IPPROTO_TCP, TCP_ULP, &mut name),
            Some(SocketOpResult::OptValue { n }) if n != 0
        );
        tls || self.ulp_owns_stream()
    }

    /// The psock a sockmap or sockhash update puts in the map: this socket's,
    /// made now if it has none (`sock_map_update_elem_sys` →
    /// `sock_map_link` → `sk_psock_init`).
    ///
    /// `precheck` is the map's own checks, which Linux makes after the
    /// socket's state and before the psock.
    ///
    /// # Errors
    ///
    /// `EOPNOTSUPP` for a socket that is not TCP, or a TCP socket neither
    /// ESTABLISHED nor LISTENing; `precheck`'s error; `EINVAL` for a socket
    /// with an upper-layer protocol and no psock yet (`sk_psock_init`:
    /// `inet_csk_has_ulp`), kTLS and `"espintcp"` alike. A socket that has a
    /// psock keeps it: Linux only asks `sk_psock_init` for a new one.
    pub(crate) fn psock_for_map(
        self: &TcbArc<Self>,
        precheck: impl FnOnce() -> Result<(), i32>,
    ) -> Result<Arc<Psock>, i32> {
        let tcp = matches!(self.domain, AF_INET | AF_INET6)
            && self.kind == SOCK_STREAM
            && matches!(self.protocol, 0 | IPPROTO_TCP);
        if !tcp {
            return Err(EOPNOTSUPP);
        }
        let (established, listener) = self.psock_tcp_state();
        if !established && !listener {
            return Err(EOPNOTSUPP);
        }
        precheck()?;
        if let Some(p) = self.psock().filter(|p| p.is_live()) {
            return Ok(p);
        }
        if self.psock_has_ulp() {
            return Err(EINVAL);
        }
        let cookie = self.sock_cookie();
        let tx = self.loopback_rings().map(|(_, tx)| tx);
        let tcb = if listener { None } else { self.kernel_tcb_id() };
        let mut wake = None;
        let psock = {
            let mut g = self.psock.psock.lock();
            if let Some(p) = g.as_ref().filter(|p| p.is_live()) {
                return Ok(Arc::clone(p));
            }
            let me: TcbWeak<SocketFile> = TcbArc::downgrade(self);
            let me: TcbWeak<dyn PsockSocket> = me;
            let p = Psock::new(me, cookie, listener);
            // The receive and send paths know the psock before another
            // update can find it here and link its programs (Linux holds the
            // socket's lock from `sk_psock_init` to `sk_psock_start_verdict`).
            if let Some(tx) = tx {
                tx.psock.set_writer(&p);
            }
            if let Some(tcb) = tcb {
                wake = narf_net::tcp_bpf::attach(tcb, &p).then_some(tcb);
            }
            *g = Some(Arc::clone(&p));
            self.psock.on.store(true, Ordering::Release);
            p
        };
        // Whoever waited for bytes of an earlier psock, without its lock.
        if let Some(tcb) = wake {
            narf_net::tcp_bpf::wake(tcb);
        }
        // Linux adds the socket under its lock. A connection that ended before
        // the psock was in place was not unhashed.
        if !listener && !self.psock_tcp_state().0 {
            skmsg::release(&psock);
            return Err(EOPNOTSUPP);
        }
        Ok(psock)
    }

    /// Test hook: give this socket a psock no map holds, without
    /// [`Self::psock_for_map`]'s checks, to reach the paths Linux guards
    /// against a psock appearing under an upper-layer protocol.
    #[cfg(feature = "kernel-test")]
    pub(super) fn psock_attach_for_test(self: &TcbArc<Self>) -> Arc<Psock> {
        let me: TcbWeak<SocketFile> = TcbArc::downgrade(self);
        let me: TcbWeak<dyn PsockSocket> = me;
        let p = Psock::new(me, self.sock_cookie(), false);
        *self.psock.psock.lock() = Some(Arc::clone(&p));
        self.psock.on.store(true, Ordering::Release);
        p
    }

    /// `dispatch_op` hook: a send on a socket whose psock has an SK_MSG
    /// verdict goes through it. Hands back every other op.
    pub(super) fn sockmap_dispatch<'a>(
        &self,
        op: SocketOp<'a>,
    ) -> Result<SocketOpResult, SocketOp<'a>> {
        if !self.psock.on.load(Ordering::Acquire) {
            return Err(op);
        }
        let Some(psock) = self.psock() else {
            return Err(op);
        };
        match op {
            SocketOp::Send { buf, flags, addr } => {
                if psock.msg_prog().is_none() {
                    skmsg::pump(&psock);
                    return Err(SocketOp::Send { buf, flags, addr });
                }
                Ok(match skmsg::sendmsg(&psock, buf, 0) {
                    Ok(n) if n == 0 && !buf.is_empty() => {
                        SocketOpResult::Err(SockError::WouldBlock)
                    }
                    Ok(n) => SocketOpResult::Ok(n as u64),
                    Err(e) => SocketOpResult::Err(SockError::from_stack(e)),
                })
            }
            other => Err(other),
        }
    }

    /// The loopback send hook: bytes written into `tx` go to the reading
    /// socket's psock while it has a receive verdict. `None` when it has
    /// none and the bytes go into the ring as usual.
    pub(super) fn psock_peer_rx(
        &self,
        tx: &RingBuf,
        buf: &[u8],
        depth: u32,
    ) -> Option<Result<usize, SockError>> {
        let psock = tx.psock.rx_psock()?;
        let n = skmsg::rx_input(&psock, buf, depth)?;
        if tx.psock.has_space() == Some(false) {
            // The ring itself saw nothing of this: a sender that now waits
            // must not find it writable.
            tx.sync_readiness(0);
        }
        Some(Ok(n))
    }

    /// Around a loopback receive from `rx`: deliver this socket's judged
    /// bytes waiting for room in `rx`, and let the socket writing `rx` move
    /// what waits for room in it.
    pub(super) fn psock_pump_rx(&self, rx: &RingBuf) {
        if let Some(own) = self.psock() {
            skmsg::pump(&own);
        }
        if let Some(writer) = rx.psock.writer_psock() {
            skmsg::pump(&writer);
        }
    }

    /// `tcp_bpf_recvmsg`: a read of kernel-TCP connection `tcb` while this
    /// socket has a psock. `None`: TCP answers it.
    pub(super) fn psock_tcp_recv(
        &self,
        tcb: u32,
        buf: &mut [u8],
        flags: u32,
    ) -> Option<Result<usize, SockError>> {
        if !self.psock.on.load(Ordering::Acquire) {
            return None;
        }
        narf_net::tcp_bpf::recv(tcb, buf, flags & MSG_PEEK != 0)
            .map(|r| r.map_err(SockError::from_stack))
    }

    /// `sock_map_unhash`: this socket reached TCP_CLOSE while it stays open
    /// (a listener that stopped, `tcp_disconnect`), so it leaves every map.
    /// Not to be called with `self.state` locked.
    pub(super) fn psock_unhash(&self) {
        if let Some(psock) = self.psock() {
            skmsg::release(&psock);
        }
    }

    /// This end of the loopback connection `(rx, tx)` sent its FIN, or with
    /// `reset` an RST. After both ends' FINs, or a reset, both sockets are
    /// in TCP_CLOSE or TIME-WAIT and leave their maps (`sock_map_unhash`).
    /// Not to be called with `self.state` locked.
    pub(super) fn psock_loopback_fin(rx: &RingBuf, tx: &RingBuf, reset: bool) {
        tx.psock.fin.store(true, Ordering::SeqCst);
        if reset {
            rx.psock.fin.store(true, Ordering::SeqCst);
        }
        if !rx.psock.fin.load(Ordering::SeqCst) {
            return;
        }
        for ring in [rx, tx] {
            if let Some(psock) = ring.psock.writer_psock() {
                skmsg::release(&psock);
            }
        }
    }

    /// `sock_map_close`: the socket is going away, so its psock leaves every
    /// map. Called from `Drop`, when nothing else can reach the socket.
    pub(super) fn psock_release(&self) {
        let Some(psock) = self.psock.psock.lock().take() else {
            return;
        };
        self.psock.on.store(false, Ordering::Release);
        if let Some(tcb) = self.kernel_tcb_id() {
            narf_net::tcp_bpf::unhash(tcb);
        }
        skmsg::release(&psock);
        // The rings outlive this end: the peer still holds them.
        if let Some((rx, tx)) = self.loopback_rings() {
            let _ = rx.psock.clear_rx(Arc::as_ptr(&psock));
            tx.psock.clear_writer(Arc::as_ptr(&psock));
        } else if let Some(tcb) = self.kernel_tcb_id() {
            narf_net::tcp_bpf::detach(tcb, Arc::as_ptr(&psock));
        }
    }
}

impl PsockSocket for SocketFile {
    fn psock_ingress(&self, data: &[u8]) -> Option<usize> {
        let Some((rx, _)) = self.loopback_rings() else {
            return narf_net::tcp_bpf::ingress(self.kernel_tcb_id()?, data);
        };
        let Ok(n) = rx.write_judged(data) else {
            // sk_psock_backlog: -EAGAIN, again a jiffy later. No reader comes
            // to an empty ring.
            if let Some(psock) = self.psock() {
                skmsg::retry(&psock);
            }
            return Some(0);
        };
        if n > 0 {
            rx.wake_reader();
        }
        Some(n)
    }

    fn psock_egress(&self, data: &[u8], depth: u32) -> Result<usize, i32> {
        match self.do_send_at(data, MSG_NOSIGNAL, None, depth) {
            Ok(n) => Ok(n),
            Err(SockError::WouldBlock) => Ok(0),
            Err(e) => Err(e.errno()),
        }
    }

    fn psock_meta(&self) -> SkMeta {
        let mut m = SkMeta {
            family: u32::from(self.domain),
            ..SkMeta::default()
        };
        let wired = match &*self.state.lock() {
            SocketState::InetConnected {
                peer_addr,
                peer_port,
                local_addr,
                local_port,
                ..
            } => {
                m.remote_ip4 = SkMeta::ip4_word(peer_addr.to_be_bytes());
                m.local_ip4 = SkMeta::ip4_word(local_addr.to_be_bytes());
                m.remote_port = SkMeta::remote_port_word(*peer_port);
                m.local_port = u32::from(*local_port);
                return m;
            }
            SocketState::Inet6Connected {
                peer_addr,
                peer_port,
                local_addr,
                local_port,
                ..
            } => {
                m.remote_ip6 = SkMeta::ip6_words(*peer_addr);
                m.local_ip6 = SkMeta::ip6_words(*local_addr);
                m.remote_port = SkMeta::remote_port_word(*peer_port);
                m.local_port = u32::from(*local_port);
                return m;
            }
            SocketState::InetListener { addr, port, .. } => {
                m.local_ip4 = SkMeta::ip4_word(addr.to_be_bytes());
                m.local_port = u32::from(*port);
                return m;
            }
            SocketState::Inet6Listener { addr, port, .. } => {
                m.local_ip6 = SkMeta::ip6_words(*addr);
                m.local_port = u32::from(*port);
                return m;
            }
            SocketState::InetWired { tcb_id, .. } => (*tcb_id, false),
            SocketState::Inet6Wired { tcb_id, .. } => (*tcb_id, true),
            _ => return m,
        };
        match wired {
            (id, false) => {
                if let Some((local, lport, peer, pport)) = narf_net::tcp_stack::endpoints(id) {
                    m.local_ip4 = SkMeta::ip4_word(local);
                    m.remote_ip4 = SkMeta::ip4_word(peer);
                    m.local_port = u32::from(lport);
                    m.remote_port = SkMeta::remote_port_word(pport);
                }
            }
            (id, true) => {
                if let Some((local, lport, peer, pport)) = narf_net::tcp_stack::endpoints6(id) {
                    m.local_ip6 = SkMeta::ip6_words(local);
                    m.remote_ip6 = SkMeta::ip6_words(peer);
                    m.local_port = u32::from(lport);
                    m.remote_port = SkMeta::remote_port_word(pport);
                }
            }
        }
        m
    }

    fn psock_set_rx(&self, psock: &Arc<Psock>, on: bool) -> bool {
        let Some((rx, _)) = self.loopback_rings() else {
            return self
                .kernel_tcb_id()
                .is_some_and(|tcb| narf_net::tcp_bpf::set_rx(tcb, Arc::as_ptr(psock), on));
        };
        if on {
            rx.psock.set_rx(psock);
        } else if !rx.psock.clear_rx(Arc::as_ptr(psock)) {
            return false;
        }
        // Whether the other end can write now depends on something else, and
        // without a psock nothing holds back the end of the stream.
        rx.sync_readiness(narf_filesystem::POLL_OUT | narf_filesystem::POLL_IN);
        if !on {
            rx.wake_reader();
        }
        true
    }

    fn psock_rx_progress(&self) {
        if let Some((rx, _)) = self.loopback_rings() {
            // What the other end could not send into this one's psock. From
            // the work item, as it is another socket's backlog.
            if let Some(writer) = rx.psock.writer_psock() {
                skmsg::schedule(&writer, 0);
            }
            // The other end's sender (`sk_write_space`), and a reader that
            // waited for the end of the stream.
            let closed = rx.is_closed();
            let end = if closed { narf_filesystem::POLL_IN } else { 0 };
            rx.sync_readiness(narf_filesystem::POLL_OUT | end);
            if closed {
                rx.wake_reader();
            }
        } else if let Some(tcb) = self.kernel_tcb_id() {
            narf_net::tcp_bpf::rx_progress(tcb);
        }
    }

    fn psock_error(&self, err: i32) {
        if let Some((rx, tx)) = self.loopback_rings() {
            self.set_pending_error(SockError::from_stack(err));
            // sk_error_report: a poller hears of errors on the ring it sends
            // into, a reader on the other one.
            tx.readiness().notify(narf_filesystem::POLL_ERR);
            rx.readiness().notify(narf_filesystem::POLL_IN);
            rx.wake_reader();
        } else if let Some(tcb) = self.kernel_tcb_id() {
            narf_net::tcp_bpf::report_error(tcb, err);
        }
    }

    fn psock_detach(&self, psock: &Psock) {
        {
            let mut g = self.psock.psock.lock();
            if g.as_ref()
                .is_some_and(|p| core::ptr::eq(Arc::as_ptr(p), psock))
            {
                *g = None;
                self.psock.on.store(false, Ordering::Release);
            }
        }
        if let Some((rx, tx)) = self.loopback_rings() {
            let _ = rx.psock.clear_rx(psock);
            tx.psock.clear_writer(psock);
        } else if let Some(tcb) = self.kernel_tcb_id() {
            narf_net::tcp_bpf::detach(tcb, psock);
        }
    }
}
