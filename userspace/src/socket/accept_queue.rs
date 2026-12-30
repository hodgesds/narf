// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Related Linux source: net/ipv4/tcp_minisocks.c (tcp_check_req),
// net/ipv4/inet_connection_sock.c (reqsk_timer_handler, inet_csk_reqsk_queue_add,
// inet_csk_listen_stop), net/ipv4/tcp_input.c (tcp_conn_request) of v7.4.
// Linux kernel credits: see LICENSES.md.

//! The connections within the host that a TCP listener has not accepted yet.
//!
//! A connect to a listener of this host joins two rings, and both ends are there at once.
//! With `TCP_DEFER_ACCEPT` the listener's end is half-open at first, as with a connection
//! from elsewhere (`narf_net::tcp::defer`): `accept` returns it when the client has sent
//! data or a FIN, or when the timeouts that the option stands for are over. The client is
//! connected all the time and knows nothing of that.
//!
//! The backlog of a listener is for these connections and those from other hosts together,
//! so the listener in the stack counts them too (`narf_net::tcp::backlog`).

use alloc::sync::Arc;
use core::sync::atomic::{AtomicBool, AtomicU64, AtomicU8, Ordering};

use narf_filesystem::POLL_IN;
use narf_lib::readiness::Readiness;
use narf_lib::sync::{with_shared_alloc, IrqSafeSpinLock};
use narf_lib::sysctl::tcp::Tunables;
use narf_lib::tcb_arena::{TcbArc, TcbWeak};
use narf_lib::tcb_map::{TcbChunks, TcbQueue};
use narf_net::netlink_diag::DiagRequest;
use narf_net::tcp::backlog::{self, Waiting, WithinHost};
use narf_net::tcp::defer::secs_to_retrans;
use narf_net::tcp::within_host::End;
use narf_scheduler::narf_time::timer::{
    del_timer, jiffies, jiffies_to_ns, mod_timer_checked, ns_to_jiffies, TimerList, TimerRef,
};
use narf_scheduler::workqueue::{schedule_work, WorkFn, WorkRef, WorkStruct};

use super::{RingBuf, SocketFile, SocketState};

/// The [`HalfOpen::turn`] of a connection that is not established.
const NONE_YET: u64 = 0;
/// That of one which does not wait: it has no place in the queue, or no need to.
const NOT_WAITING: u64 = 1;
/// That of one which has been reset.
const RESET: u64 = u64::MAX - 1;
/// That of one that its listener has forgotten, or whose listener is gone.
const LISTENER_GONE: u64 = u64::MAX;

/// Connections are accepted in the order in which they were established.
static TURNS: AtomicU64 = AtomicU64::new(NOT_WAITING + 1);

fn next_turn() -> u64 {
    TURNS.fetch_add(1, Ordering::Relaxed)
}

/// The listener's end of a connection that waits for the client's data (`request_sock`
/// with `acked` set).
#[repr(C)]
#[derive(Debug)]
pub(super) struct HalfOpen {
    /// The timer of the SYN-ACK. While it runs it holds a reference.
    timer: TimerList,
    turn: AtomicU64,
    /// `num_timeout`.
    timeouts: AtomicU8,
    /// It has not timed out yet, and counts as young.
    young: AtomicBool,
    /// The client has answered, but the accept queue was full (`inet_rsk(req)->acked`).
    answered: AtomicBool,
    /// The client has sent data or a FIN, which nobody has acknowledged, so that it would
    /// send that again.
    sent: AtomicBool,
    /// Where it counts.
    within: TcbArc<WithinHost>,
    /// The listener's end, which has the counters.
    end: End,
    net_ns_id: u64,
    listener: TcbWeak<SocketFile>,
    /// Where the listener waits for connections.
    readiness: Arc<Readiness>,
    /// The socket that nobody will accept any more.
    orphan: IrqSafeSpinLock<Option<TcbArc<SocketFile>>>,
}

/// Those of [`HalfOpen::orphan`] whose client has sent something: it is reset, as with every
/// connection that is closed before `accept` returned it. And the listeners that a timer has
/// looked at.
static TO_RESET: IrqSafeSpinLock<TcbChunks<TcbArc<SocketFile>>> =
    IrqSafeSpinLock::new(TcbChunks::new());
/// Those which have been reset: they leave the queue of their listener.
static TO_FORGET: IrqSafeSpinLock<TcbChunks<Arc<HalfOpen>>> =
    IrqSafeSpinLock::new(TcbChunks::new());
static RESET_WORK: WorkStruct = WorkStruct::new(WorkFn::Sync(reset_work));

/// Let go of `socket` in a work. The last reference to a socket ends it, and its network
/// namespace may end with it, which is not for a timer to do.
fn end_in_work(socket: TcbArc<SocketFile>) {
    TO_RESET.lock().push(socket);
    // SAFETY: a static work, which is never freed. One that is pending finds this socket too.
    let _ = unsafe { schedule_work(&RESET_WORK) };
}

fn reset_work(_: WorkRef) {
    let sockets = core::mem::take(&mut *TO_RESET.lock());
    drop(sockets);
    let forgotten = core::mem::take(&mut *TO_FORGET.lock());
    for half_open in forgotten {
        let Some(listener) = half_open.listener.upgrade() else {
            continue;
        };
        let socket = match &mut *listener.state.lock() {
            SocketState::InetListener { pending, .. }
            | SocketState::Inet6Listener { pending, .. } => pending.forget(&half_open),
            _ => None,
        };
        // Closed without the lock, unless the client does not know yet.
        match socket {
            Some(socket) if half_open.turn.load(Ordering::Acquire) == LISTENER_GONE => {
                half_open.keep(socket);
            }
            socket => drop(socket),
        }
    }
}

/// `reqsk_timeout`: the wait after `timeouts` timeouts, in nanoseconds.
fn timeout_ns(timeouts: u8) -> u64 {
    const RTO_MAX: u64 = 120;
    1_000_000_000 * (1u64 << timeouts.min(7)).min(RTO_MAX)
}

impl HalfOpen {
    /// For a connection to `listener`, whose end is `end`. The caller has not locked the
    /// state of the listener.
    pub(super) fn new(listener: &TcbArc<SocketFile>, end: End) -> Arc<Self> {
        let within = match &*listener.state.lock() {
            SocketState::InetListener { pending, .. }
            | SocketState::Inet6Listener { pending, .. } => Some(pending.within.clone()),
            _ => None,
        };
        let half_open = Self {
            timer: TimerList::new(timed_out, 0),
            turn: AtomicU64::new(NOT_WAITING),
            timeouts: AtomicU8::new(0),
            young: AtomicBool::new(false),
            answered: AtomicBool::new(false),
            sent: AtomicBool::new(false),
            end,
            net_ns_id: listener.net_ns_id(),
            // One that does not listen any more takes no connection.
            within: within.unwrap_or_else(|| TcbArc::new(WithinHost::default())),
            listener: TcbArc::downgrade(listener),
            readiness: listener.listener_readiness.clone(),
            orphan: IrqSafeSpinLock::new(None),
        };
        // Shared: the wheel links it with the timers of every protection domain.
        with_shared_alloc(|| Arc::new(half_open))
    }

    /// Its place in the order of [`TURNS`], if it is established.
    fn turn(&self) -> Option<u64> {
        match self.turn.load(Ordering::Acquire) {
            NONE_YET | RESET | LISTENER_GONE => None,
            turn => Some(turn),
        }
    }

    /// It is in the queue, and waits from now on.
    fn begin(self: &Arc<Self>) {
        self.within.requested();
        self.young.store(true, Ordering::Relaxed);
        self.turn.store(NONE_YET, Ordering::Release);
        self.arm();
    }

    /// Start the timer. It is not running.
    fn arm(self: &Arc<Self>) {
        let wait = timeout_ns(self.timeouts.load(Ordering::Relaxed));
        let reference = Arc::into_raw(self.clone());
        // SAFETY: the reference just made keeps the timer in its place until the timer has
        // run or `stop_timer` took it off.
        let was = unsafe { mod_timer_checked(&self.timer, jiffies() + ns_to_jiffies(wait), false) };
        if was != 0 {
            // SAFETY: from `into_raw` above. The timer already has a reference.
            drop(unsafe { Arc::from_raw(reference) });
        }
    }

    fn stop_timer(self: &Arc<Self>) {
        if del_timer(&self.timer) {
            // SAFETY: that of the timer, which has not run. The caller has its own.
            unsafe { Arc::decrement_strong_count(Arc::as_ptr(self)) };
        }
    }

    /// Whether it waits for nothing but room in the accept queue.
    fn is_answered(&self) -> bool {
        self.turn.load(Ordering::Acquire) == NONE_YET && self.answered.load(Ordering::Acquire)
    }

    /// `tcp_check_req`: the client has answered as it has to, so the connection is
    /// established. With a full accept queue it stays half-open until there is room, or
    /// with `net.ipv4.tcp_abort_on_overflow` it is reset. What it is if not established. The
    /// caller may hold locks of the client and the state of the listener.
    fn complete(self: &Arc<Self>) -> Result<(), u64> {
        if self.turn.load(Ordering::Acquire) != NONE_YET || !self.within.is_full() {
            return self.establish();
        }
        // `tcp_v4_syn_recv_sock`.
        backlog::dropped(self.net_ns_id, true);
        let ctl = narf_lib::sysctl::tcp::of(self.net_ns_id);
        if ctl.abort_on_overflow.is_on() {
            self.end.forgotten();
            self.drop_request();
        } else {
            self.answered.store(true, Ordering::Release);
        }
        Err(NONE_YET)
    }

    /// `inet_csk_complete_hashdance`: the handshake is over, and `accept` may return the
    /// connection. What the connection was before, if that is not half-open.
    fn establish(self: &Arc<Self>) -> Result<(), u64> {
        // Counted first, since `accept` may return it from then on.
        self.within.added();
        let turn = next_turn();
        let was = self
            .turn
            .compare_exchange(NONE_YET, turn, Ordering::AcqRel, Ordering::Acquire);
        if let Err(other) = was {
            self.within.removed();
            return Err(other);
        }
        self.end.established();
        self.request_over();
        self.readiness.set(POLL_IN, 0);
        self.readiness.notify(POLL_IN);
        Ok(())
    }

    /// It is not half-open any more, which only one caller finds.
    fn request_over(self: &Arc<Self>) {
        self.within
            .request_over(self.young.swap(false, Ordering::Relaxed));
        self.stop_timer();
    }

    /// The client has sent data or a FIN. The caller may hold locks of the client.
    pub(super) fn client_sent(self: &Arc<Self>) {
        self.sent.store(true, Ordering::Release);
        if self.turn().is_some() || self.complete() != Err(LISTENER_GONE) {
            return;
        }
        // No listener knows of it: a reset.
        self.reset_orphan();
    }

    /// The socket that nobody will accept is closed, which resets the client.
    fn reset_orphan(&self) {
        let Some(socket) = self.orphan.lock().take() else {
            return;
        };
        end_in_work(socket);
    }

    /// `inet_csk_reqsk_queue_drop`: a reset ends the half-open connection, which nobody has
    /// seen. The listener's end is closed soon, which resets the client unless the reset is
    /// its own. The caller may hold any lock of a socket.
    pub(super) fn drop_request(self: &Arc<Self>) {
        let was = self
            .turn
            .compare_exchange(NONE_YET, RESET, Ordering::AcqRel, Ordering::Acquire);
        if was.is_err() {
            return;
        }
        self.request_over();
        TO_FORGET.lock().push(self.clone());
        // SAFETY: a static work, which is never freed. One that is pending finds this
        // connection too.
        let _ = unsafe { schedule_work(&RESET_WORK) };
    }

    /// `reqsk_timer_handler`: the last timeout of `TCP_DEFER_ACCEPT` sends the SYN-ACK once
    /// more, and the client's answer establishes the connection without data.
    fn timeout(self: &Arc<Self>) {
        let timeouts = self.timeouts.load(Ordering::Relaxed).saturating_add(1);
        self.timeouts.store(timeouts, Ordering::Relaxed);
        if self.young.swap(false, Ordering::Relaxed) {
            self.within.aged();
        }
        let Some(listener) = self.listener.upgrade() else {
            return;
        };
        let (seconds, syncnt) = {
            let options = listener.options.lock();
            (options.tcp_defer_accept, options.tcp_syncnt as u8)
        };
        end_in_work(listener);
        let defer = secs_to_retrans(seconds.min(i32::MAX as u32) as i32);
        let ctl = narf_lib::sysctl::tcp::of(self.net_ns_id);
        let timer = self.within.synack_timer(syncnt, &ctl, defer);
        // `num_timeout` until now. The client has acknowledged the first SYN-ACK.
        let before = u32::from(timeouts) - 1;
        let resends = timer.resends(before, true);
        if timer.expires(before, true) {
            self.expire();
        } else if self.is_answered() || resends {
            if resends {
                self.end.repeated();
            }
            let _ = self.complete();
        }
        if self.turn.load(Ordering::Acquire) == NONE_YET {
            self.arm();
        }
    }

    /// `inet_csk_reqsk_queue_drop_and_put` in `reqsk_timer_handler`: the accept queue has
    /// been full for as long as a SYN-ACK is sent again. The listener forgets the
    /// connection, of which its client learns once it sends something, or sends again what
    /// nobody has acknowledged.
    fn expire(self: &Arc<Self>) {
        self.end.forgotten();
        if self.sent.load(Ordering::Acquire) {
            self.drop_request();
            return;
        }
        let was = self.turn.compare_exchange(
            NONE_YET,
            LISTENER_GONE,
            Ordering::AcqRel,
            Ordering::Acquire,
        );
        if was.is_err() {
            return;
        }
        self.request_over();
        TO_FORGET.lock().push(self.clone());
        // SAFETY: a static work, which is never freed. One that is pending finds this
        // connection too.
        let _ = unsafe { schedule_work(&RESET_WORK) };
    }

    /// `socket` is the end of a connection that its listener has forgotten.
    fn keep(&self, socket: TcbArc<SocketFile>) {
        // A connection that nobody accepts holds no port.
        socket.tcp_release_port();
        *self.orphan.lock() = Some(socket);
        // What the client sent before there was somebody to reset it.
        if self.sent.load(Ordering::Acquire) {
            self.reset_orphan();
        }
    }

    /// The listener stops, and `socket` is not established: the client does not notice
    /// until it sends something.
    fn leave(self: &Arc<Self>, socket: TcbArc<SocketFile>) {
        // A connection that nobody accepts holds no port.
        socket.tcp_release_port();
        *self.orphan.lock() = Some(socket);
        let gone = self.turn.compare_exchange(
            NONE_YET,
            LISTENER_GONE,
            Ordering::AcqRel,
            Ordering::Acquire,
        );
        match gone {
            Ok(_) => {
                self.end.forgotten();
                self.request_over();
            }
            // Forgotten just now.
            Err(LISTENER_GONE) => {}
            Err(other) => {
                if other != RESET {
                    // Established meanwhile, so it ends with the listener.
                    self.within.removed();
                }
                let socket = self.orphan.lock().take();
                drop(socket);
                return;
            }
        }
        // What the client has sent already it sends again.
        if self.sent.load(Ordering::Acquire) {
            self.reset_orphan();
        }
    }
}

fn timed_out(timer: TimerRef) {
    // SAFETY: only `HalfOpen::new` uses this callback; the timer is the first field of the
    // `repr(C)` struct, and `arm` made this reference for it.
    let half_open = unsafe { Arc::from_raw(timer.as_ptr().cast::<HalfOpen>()) };
    half_open.timeout();
}

/// One connection.
#[derive(Debug)]
struct Child {
    socket: TcbArc<SocketFile>,
    /// When it was established, unless [`Self::half_open`] says that.
    turn: u64,
    half_open: Option<Arc<HalfOpen>>,
}

impl Child {
    fn turn(&self) -> Option<u64> {
        match &self.half_open {
            Some(half_open) => half_open.turn(),
            None => Some(self.turn),
        }
    }
}

/// What a listener has of the connections within the host. What it gives out are those that
/// are established (`icsk_accept_queue`); the others wait beside.
#[derive(Debug)]
pub(super) struct AcceptQueue {
    children: TcbQueue<Child>,
    /// Whether there may be half-open ones.
    deferring: bool,
    /// How many there are, which the listener in the stack knows too.
    within: TcbArc<WithinHost>,
}

impl Default for AcceptQueue {
    fn default() -> Self {
        Self {
            children: TcbQueue::new(),
            deferring: false,
            within: TcbArc::new(WithinHost::default()),
        }
    }
}

impl AcceptQueue {
    /// Whether there is none for `accept`.
    pub(super) fn is_empty(&self) -> bool {
        self.children.iter().all(|child| child.turn().is_none())
    }

    /// What it holds. An empty queue of the same listener stays.
    pub(super) fn take(&mut self) -> Self {
        Self {
            children: core::mem::take(&mut self.children),
            deferring: core::mem::take(&mut self.deferring),
            within: self.within.clone(),
        }
    }

    /// The listener has this backlog from now on.
    pub(super) fn set_backlog(&self, backlog: u32) {
        self.within.set_backlog(backlog);
    }

    /// The listener `listen_id` in the stack is for the same port.
    pub(super) fn share(&self, listen_id: u32) {
        backlog::share(listen_id, self.within.clone());
    }

    /// The connections that wait at this listener, with those from other hosts.
    pub(super) fn waiting(&self) -> Waiting {
        self.within.all()
    }

    /// `accept` has returned a connection: there is room for one that is half-open only
    /// because there was none.
    pub(super) fn fill(&self) {
        if !self.deferring {
            return;
        }
        let mut half_open = self.children.iter().filter_map(|c| c.half_open.as_ref());
        let answered = half_open.find(|half_open| half_open.is_answered());
        if let Some(answered) = answered.filter(|_| !self.within.is_full()) {
            let _ = answered.establish();
        }
    }

    /// The connection of `socket` to this listener is there, at first perhaps
    /// `half_open`. Whether `accept` may return it.
    pub(super) fn push_back(
        &mut self,
        socket: TcbArc<SocketFile>,
        half_open: Option<Arc<HalfOpen>>,
    ) -> bool {
        match &half_open {
            Some(half_open) => {
                self.deferring = true;
                half_open.begin();
            }
            None => self.within.added(),
        }
        let child = Child {
            socket,
            turn: next_turn(),
            half_open,
        };
        let established = child.turn().is_some();
        self.children.push_back(child);
        established
    }

    /// `reqsk_queue_remove`: the connection that was established first.
    pub(super) fn pop_front(&mut self) -> Option<TcbArc<SocketFile>> {
        let first = match self.deferring {
            false => 0,
            true => {
                let turns = self.children.iter().enumerate();
                turns
                    .filter_map(|(at, child)| Some((child.turn()?, at)))
                    .min()?
                    .1
            }
        };
        let child = self.children.remove(first)?;
        self.deferring &= !self.children.is_empty();
        match &child.half_open {
            Some(half_open) => half_open.within.removed(),
            None => self.within.removed(),
        }
        self.fill();
        Some(child.socket)
    }

    /// The socket of `half_open`, which leaves the queue without having been established.
    fn forget(&mut self, half_open: &Arc<HalfOpen>) -> Option<TcbArc<SocketFile>> {
        let is_it = |child: &Child| match &child.half_open {
            Some(of_child) => Arc::ptr_eq(of_child, half_open),
            None => false,
        };
        let at = self.children.iter().position(is_it)?;
        let child = self.children.remove(at)?;
        self.deferring &= !self.children.is_empty();
        Some(child.socket)
    }

    /// `inet_csk_listen_stop`: what was not accepted is reset.
    pub(super) fn clear(&mut self) {
        // One at a time: this is on the stack while a socket ends, and all that ends with it.
        while let Some(child) = self.children.pop_front() {
            match child.half_open {
                Some(half_open) if half_open.turn().is_none() => half_open.leave(child.socket),
                Some(half_open) => half_open.within.removed(),
                None => self.within.removed(),
            }
        }
        self.deferring = false;
    }

    /// `tcp_conn_request` for the SYN of a connection within the host, with `waiting` at
    /// the listener, its `backlog` and the sysctls `ctl`. With more than the backlog that
    /// are established (`sk_acceptq_is_full`) the SYN is dropped, which is `None`; with
    /// more than that half-open there is a SYN cookie, or without cookies the same.
    /// Otherwise it is whether the connection may wait for data if it `defers` that: one
    /// that a cookie stands for cannot.
    pub(super) fn admits(
        waiting: Waiting,
        backlog: u32,
        defers: bool,
        ctl: &Tunables,
    ) -> Option<bool> {
        let syncookies = ctl.syncookies.unsigned();
        let overflow = syncookies == 2 || waiting.half_open > backlog as usize;
        if waiting.established > backlog as usize || (overflow && syncookies == 0) {
            return None;
        }
        let most = i64::from(ctl.max_syn_backlog.int());
        let last_quarter = most - (waiting.half_open as i64) < most >> 2;
        let kept = !defers || syncookies != 0 || !last_quarter;
        kept.then_some(defers && !overflow)
    }
}

impl Drop for AcceptQueue {
    fn drop(&mut self) {
        self.clear();
    }
}

/// What the end of a connection within the host that reads a ring is in a listing.
pub(super) enum Entry {
    Socket,
    /// `TCP_NEW_SYN_RECV`.
    Request(DiagRequest),
    /// Of a listener that is gone: nothing.
    None,
}

impl RingBuf {
    pub(super) fn reader_entry(&self) -> Entry {
        let Some(half_open) = &self.half_open else {
            return Entry::Socket;
        };
        match half_open.turn.load(Ordering::Acquire) {
            NONE_YET => {
                let left = half_open.timer.expires().saturating_sub(jiffies());
                Entry::Request(DiagRequest {
                    timeouts: u32::from(half_open.timeouts.load(Ordering::Relaxed)),
                    expires_ms: (jiffies_to_ns(left) / 1_000_000) as u32,
                })
            }
            RESET | LISTENER_GONE => Entry::None,
            _ => Entry::Socket,
        }
    }
}
