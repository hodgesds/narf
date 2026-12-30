// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Related Linux source: net/ipv4/tcp_timer.c (tcp_retransmit_timer, tcp_write_timeout),
// net/ipv4/tcp_input.c (tcp_conn_request, tcp_rcv_synsent_state_process,
// tcp_finish_connect), net/ipv4/af_inet.c (__inet_stream_connect) of v7.4.
// Linux kernel credits: see LICENSES.md.

//! A connect(2) to a listener of this host whose accept queue is full.
//!
//! The listener drops the SYN, so the socket is in `SYN_SENT` with a connection of the
//! network stack, whose timer sends the SYN again until `ETIMEDOUT`: a blocking call waits,
//! a non-blocking one is `EINPROGRESS`, and poll, `SO_ERROR`, `TCP_INFO` and the listings go
//! by that connection. Each SYN looks for a listener again. The one that finds room joins
//! two rings as at once ([`SocketFile::tcp_offer`]), and the connection of the stack is over.

use alloc::collections::BTreeMap;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::net::IpAddr;
use core::sync::atomic::Ordering;
use narf_lib::tcb_arena::{TcbArc, TcbWeak};

use narf_lib::sync::IrqSafeSpinLock;
use narf_net::tcp::within_host;
use narf_net::tcp_stack::{self, ConnectOptions};
use narf_scheduler::workqueue::{schedule_work, WorkFn, WorkRef, WorkStruct};

use super::inet_listen::{listener4, listener6, Arriving};
use super::{errno, RingBuf, SockError, SocketFile, SocketOpResult, SocketState};

/// The sockets that wait, by their connection in the stack.
static WAITING: IrqSafeSpinLock<Waiting> = IrqSafeSpinLock::new(Waiting {
    sockets: BTreeMap::new(),
    sweep_at: 0,
});
/// Those whose SYN has gone out again, or whose connect has failed.
static ARRIVED: IrqSafeSpinLock<Vec<u32>> = IrqSafeSpinLock::new(Vec::new());
static WORK: WorkStruct = WorkStruct::new(WorkFn::Sync(answer_syns));

struct Waiting {
    sockets: BTreeMap<u32, TcbWeak<SocketFile>>,
    /// With so many, those that are gone are taken out before one is added.
    sweep_at: usize,
}

impl Waiting {
    fn add(&mut self, id: u32, socket: TcbWeak<SocketFile>) {
        if self.sockets.len() >= self.sweep_at {
            self.sockets.retain(|_, socket| socket.strong_count() != 0);
            // At twice of what is left, so that one that is added costs the same however
            // many wait.
            self.sweep_at = self.sockets.len().max(32) * 2;
        }
        self.sockets.insert(id, socket);
    }
}

/// [`ConnectOptions::on_syn`]: from the timer of the connection, so the listener is looked
/// for in a work.
fn syn_arrived(id: u32) {
    ARRIVED.lock().push(id);
    // SAFETY: a static work, which is never freed. One that is pending finds this
    // connection too.
    let _ = unsafe { schedule_work(&WORK) };
}

fn answer_syns(_: WorkRef) {
    let arrived = core::mem::take(&mut *ARRIVED.lock());
    for id in arrived {
        let socket = WAITING.lock().sockets.get(&id).and_then(TcbWeak::upgrade);
        if let Some(socket) = socket {
            socket.tcp_answer_syn(id);
        }
    }
}

impl SocketFile {
    /// `tcp_connect`: the listener for `conn` has dropped the first SYN. The port of this
    /// end stays with the socket, until the connect fails.
    pub(super) fn tcp_syn_sent(self: &TcbArc<Self>, conn: Arriving) -> SocketOpResult {
        let options = ConnectOptions {
            on_syn: Some(syn_arrived),
            ..self.tcp_unheard_options()
        };
        let begun = match tcp_stack::connect_unheard_in(conn.ns, conn.from, conn.to, options) {
            Ok(id) => {
                *self.syn_wait.lock() = Some(conn);
                WAITING.lock().add(id, TcbArc::downgrade(self));
                within_host::syn_dropped(conn.ns);
                self.inet_connect_begun(id, self.wired_to(id, conn.to))
            }
            Err(e) => SocketOpResult::Err(SockError::from_stack(e)),
        };
        if !matches!(begun, SocketOpResult::Err(SockError::InProgress)) {
            self.tcp_unclaim_port(conn.from.port());
        }
        begun
    }

    /// The SYN of the connection `id`, which this socket waits for, comes in again.
    fn tcp_answer_syn(self: &TcbArc<Self>, id: u32) {
        let conn = *self.syn_wait.lock();
        let Some(conn) = conn.filter(|_| self.kernel_tcb_id() == Some(id)) else {
            WAITING.lock().sockets.remove(&id);
            return;
        };
        if !within_host::connect_waits(id) {
            return self.tcp_connect_failed(id, conn);
        }
        let Arriving { ns, from, to, .. } = conn;
        let listener = match to.ip() {
            IpAddr::V4(ip) => listener4(ip.into(), &conn),
            IpAddr::V6(ip) => listener6(ip.octets(), &conn),
        };
        let Some((ours, theirs)) = self.tcp_handshake_fields(to, listener.as_deref()) else {
            return within_host::syn_dropped(ns);
        };
        if !tcp_stack::loopback_answer_passes(id, from, to, &ours, theirs.as_ref()) {
            return;
        }
        let offered = match &listener {
            Some(listener) => self.tcp_offer(listener, conn, true),
            None => Err(SockError::ConnectionRefused),
        };
        match offered {
            Ok((tx, rx)) => self.tcp_connect_finished(id, conn, tx, rx),
            // The next SYN may find room.
            Err(SockError::AcceptQueueFull) => within_host::syn_dropped(ns),
            Err(_) => {
                within_host::connect_refused(id);
                self.tcp_connect_failed(id, conn);
            }
        }
    }

    /// `tcp_set_state` to TCP_CLOSE, `inet_put_port`: a port that the connect chose is free
    /// at once, though the socket has the error yet. One that was bound stays.
    fn tcp_connect_failed(&self, id: u32, conn: Arriving) {
        WAITING.lock().sockets.remove(&id);
        let state = self.state.lock();
        // Another connect of this socket may have the same port.
        if matches!(
            &*state,
            SocketState::InetWired { tcb_id, .. } | SocketState::Inet6Wired { tcb_id, .. }
                if *tcb_id == id
        ) {
            self.tcp_unclaim_port(conn.from.port());
        }
    }

    /// `tcp_finish_connect`: the listener has the other end of the rings `tx` and `rx`.
    fn tcp_connect_finished(&self, id: u32, conn: Arriving, tx: Arc<RingBuf>, rx: Arc<RingBuf>) {
        WAITING.lock().sockets.remove(&id);
        let mut state = self.state.lock();
        let waits = matches!(
            &*state,
            SocketState::InetWired { tcb_id, .. } | SocketState::Inet6Wired { tcb_id, .. }
                if *tcb_id == id
        );
        if !waits || !within_host::connect_finished(id) {
            drop(state);
            // Closed or timed out meanwhile: what the other end sends then is reset.
            RingBuf::reset_peer(&rx, &tx);
            if let Some(end) = &tx.writer {
                end.close(true, None, 0);
            }
            tx.close();
            rx.close();
            Self::psock_loopback_fin(&rx, &tx, true);
            return;
        }
        *state = self.joined_to(tx, rx, conn.from, conn.to);
        drop(state);
        self.options_within_host();
        // Who waits for the connection of the stack waits for the rings now, and hears
        // that the socket is connected (`sk_state_change`).
        if let Some(cell) = crate::handlers::tcb_cell_lookup(id) {
            cell.move_persistent(|waiter, interest, waker, exclusive| {
                self.arm_moved(waiter, interest, waker, exclusive);
                waker.wake_by_ref();
            });
        }
        narf_net::readiness::notify(u64::from(id));
        crate::handlers::clear_tcb_owner(id);
        tcp_stack::release(id);
    }

    /// `__inet_stream_connect` in SS_CONNECTING, once the connection is within the host.
    /// `None` if it is not.
    pub(super) fn connected_within_host(&self) -> Option<SocketOpResult> {
        use super::tcp_diag::{state_of, CLOSE};
        self.inet_connecting.store(false, Ordering::Release);
        let (rx, tx) = self.loopback_rings()?;
        if state_of(&rx, &tx) != CLOSE {
            return Some(SocketOpResult::Ok(0));
        }
        let aborted = SockError::Stack(errno::ECONNABORTED as i32);
        let error = tx.take_reset().unwrap_or(aborted);
        let closed = self.tcp_closed_state();
        // The rings are dropped with the state unlocked.
        let before = core::mem::replace(&mut *self.state.lock(), closed);
        drop(before);
        Some(SocketOpResult::Err(error))
    }
}

#[cfg(feature = "kernel-test")]
mod tests {
    use core::sync::atomic::AtomicU32;

    use narf_filesystem::{FileOps, POLL_IN, POLL_OUT};
    use narf_kernel_test::{kernel_test_in, TestResult};
    use narf_net::tcp::mib::{get, Mib};

    use super::super::{
        counting_waker, make_sockaddr_in, make_sockaddr_in6, SocketOp, AF_INET, AF_INET6,
        SOCK_STREAM,
    };
    use super::*;

    const PORT: u16 = 46_470;

    struct Socket(TcbArc<SocketFile>);

    impl Socket {
        fn new(family: u16) -> Self {
            Self(SocketFile::new(family, SOCK_STREAM))
        }

        fn does(&self, op: SocketOp<'_>) -> Result<u64, SockError> {
            match self.0.dispatch_op(op) {
                SocketOpResult::Ok(n) => Ok(n),
                SocketOpResult::Err(e) => Err(e),
                _ => Err(SockError::InvalidArg),
            }
        }

        fn connect(&self, family: u16) -> Result<u64, SockError> {
            let mut ip = [0; 16];
            ip[15] = 1;
            let addr = match family {
                AF_INET => make_sockaddr_in(0x7f00_0001, PORT),
                _ => make_sockaddr_in6(ip, PORT),
            };
            self.does(SocketOp::Connect { addr })
        }

        /// The SYN goes out again.
        fn sends_again(&self) -> bool {
            let id = self.0.kernel_tcb_id();
            if let Some(id) = id {
                self.0.tcp_answer_syn(id);
            }
            id.is_some()
        }
    }

    impl Drop for Socket {
        fn drop(&mut self) {
            self.0.unregister();
        }
    }

    /// A listener for the family that holds one connection.
    fn full_listener(family: u16) -> Result<(Socket, Socket), &'static str> {
        // No connection of the one before holds the port.
        narf_net::tcp::tw::__clear();
        let listener = Socket::new(family);
        let addr = match family {
            AF_INET => make_sockaddr_in(0, PORT),
            _ => make_sockaddr_in6([0; 16], PORT),
        };
        if listener.does(SocketOp::Bind { addr }) != Ok(0)
            || listener.does(SocketOp::Listen { backlog: 0 }) != Ok(0)
        {
            return Err("setup: no listener");
        }
        let first = Socket::new(family);
        match first.connect(family) {
            Ok(0) => Ok((listener, first)),
            _ => Err("setup: the first connection was not taken"),
        }
    }

    fn accept(listener: &Socket) -> Result<Socket, &'static str> {
        match listener.0.dispatch_op(SocketOp::Accept) {
            SocketOpResult::Accepted { socket, .. } => Ok(Socket(socket)),
            _ => Err("accept has no connection"),
        }
    }

    fn a_full_queue(family: u16) -> Result<(), &'static str> {
        let already = Err(SockError::Stack(errno::EALREADY as i32));
        let (listener, _first) = full_listener(family)?;
        let drops = || get(0, Mib::ListenDrops);
        let before = drops();
        let late = Socket::new(family);
        if late.connect(family) != Err(SockError::InProgress) || late.connect(family) != already {
            return Err("a connect to a full queue is not in progress");
        }
        let wakes = Arc::new(AtomicU32::new(0));
        let waker = counting_waker(&wakes);
        let armed = late
            .0
            .arm_readiness_persistent(7, POLL_IN | POLL_OUT, &waker);
        if armed != Some(0) || late.0.poll_readiness() != 0 {
            return Err("a socket in SYN_SENT polls something");
        }
        if !late.sends_again() || late.connect(family) != already || drops() != before + 2 {
            return Err("a SYN to a full queue was not dropped");
        }
        let _one = accept(&listener)?;
        if !late.sends_again() || late.0.kernel_tcb_id().is_some() || drops() != before + 2 {
            return Err("the SYN after an accept found no room");
        }
        if wakes.swap(0, Ordering::Relaxed) == 0 || late.0.poll_readiness() & POLL_OUT == 0 {
            return Err("a poll was not told of the connection");
        }
        if late.connect(family) != Ok(0) || late.connect(family) != Err(SockError::AlreadyConnected)
        {
            return Err("connect does not say once that it is connected");
        }
        let server = accept(&listener)?;
        let sent = server.does(SocketOp::Send {
            buf: b"hello",
            flags: 0,
            addr: None,
        });
        if sent != Ok(5) || wakes.load(Ordering::Relaxed) == 0 || late.0.inq_bytes() != 5 {
            return Err("who polled in SYN_SENT does not hear of data");
        }
        late.0.disarm_readiness(7);
        Ok(())
    }

    fn a_listener_that_goes(family: u16) -> Result<(), &'static str> {
        let (listener, _first) = full_listener(family)?;
        let late = Socket::new(family);
        if late.connect(family) != Err(SockError::InProgress) {
            return Err("a connect to a full queue is not in progress");
        }
        let port = {
            let bound = late.0.local_addr().ok_or("no local address")?;
            u16::from_be_bytes([bound.body[0], bound.body[1]])
        };
        let takes_the_port = || {
            let mut ip = [0; 16];
            ip[15] = 1;
            Socket::new(family).does(SocketOp::Bind {
                addr: match family {
                    AF_INET => make_sockaddr_in(0x7f00_0001, port),
                    _ => make_sockaddr_in6(ip, port),
                },
            })
        };
        if takes_the_port() != Err(SockError::AddrInUse) {
            return Err("a socket in SYN_SENT does not hold its port");
        }
        drop(listener);
        if !late.sends_again() {
            return Err("the connect ended with its listener");
        }
        if takes_the_port() != Ok(0) {
            return Err("a connect that failed holds its port");
        }
        match late.connect(family) {
            Err(e) if e.errno() == errno::ECONNREFUSED as i32 => Ok(()),
            _ => Err("a SYN that finds no listener is not refused"),
        }
    }

    /// `tcp_conn_request`, `__inet_stream_connect`: a connect to a listener with a full
    /// accept queue goes on in the background, by the SYNs that are sent again, until there
    /// is room, or no listener.
    fn smoke_connect_waits_for_room_in_syn_sent() -> TestResult {
        for family in [AF_INET, AF_INET6] {
            if let Err(e) = a_full_queue(family).and_then(|()| a_listener_that_goes(family)) {
                return TestResult::Fail(e);
            }
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "userspace/tcp_connect",
        smoke_connect_waits_for_room_in_syn_sent
    );
}
