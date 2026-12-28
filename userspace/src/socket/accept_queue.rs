// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Related Linux source: net/ipv4/tcp_minisocks.c (tcp_check_req),
// net/ipv4/inet_connection_sock.c (reqsk_timer_handler, inet_csk_reqsk_queue_add,
// inet_csk_listen_stop), net/ipv4/tcp_input.c (tcp_conn_request),
// net/ipv4/tcp_ipv4.c (get_openreq4) of v6.17.
// Linux kernel credits: see LICENSES.md.

//! The connections within the host that a TCP listener has not accepted yet.
//!
//! A connect to a listener of this host joins two rings, and both ends are there at once.
//! With `TCP_DEFER_ACCEPT` the listener's end is half-open at first, as with a connection
//! from elsewhere (`narf_net::tcp::defer`): `accept` returns it when the client has sent
//! data or a FIN, or when the timeouts that the option stands for are over. The client is
//! connected all the time and knows nothing of that.

use alloc::collections::VecDeque;
use alloc::sync::{Arc, Weak};
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, AtomicU8, Ordering};

use narf_filesystem::procfs::net::{TcbSnapshot, TcpRow};
use narf_filesystem::POLL_IN;
use narf_lib::readiness::Readiness;
use narf_lib::sync::IrqSafeSpinLock;
use narf_lib::sysctl::ipv4::{clamp_backlog, TCP_MAX_SYN_BACKLOG, TCP_SYNCOOKIES};
use narf_net::tcp::defer::secs_to_retrans;
use narf_scheduler::narf_time::timer::{
    del_timer, jiffies, jiffies_to_ns, mod_timer_checked, ns_to_jiffies, TimerList, TimerRef,
};
use narf_scheduler::workqueue::{schedule_work, WorkFn, WorkRef, WorkStruct};

use super::{RingBuf, SocketFile};

/// The [`HalfOpen::turn`] of a connection that is not established.
const NONE_YET: u64 = 0;
/// That of one which does not wait: it has no place in the queue, or no need to.
const NOT_WAITING: u64 = 1;
/// That of one whose listener is gone.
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
    listener: Weak<SocketFile>,
    /// Where the listener waits for connections.
    readiness: Arc<Readiness>,
    /// The socket that nobody will accept, since its listener is gone.
    orphan: IrqSafeSpinLock<Option<Arc<SocketFile>>>,
}

/// Those of [`HalfOpen::orphan`] whose client has sent something: it is reset, which is
/// closing the socket.
static TO_RESET: IrqSafeSpinLock<Vec<Arc<SocketFile>>> = IrqSafeSpinLock::new(Vec::new());
static RESET_WORK: WorkStruct = WorkStruct::new(WorkFn::Sync(reset_work));

fn reset_work(_: WorkRef) {
    let sockets = core::mem::take(&mut *TO_RESET.lock());
    drop(sockets);
}

/// `reqsk_timeout`: the wait after `timeouts` timeouts, in nanoseconds.
fn timeout_ns(timeouts: u8) -> u64 {
    const RTO_MAX: u64 = 120;
    1_000_000_000 * (1u64 << timeouts.min(7)).min(RTO_MAX)
}

impl HalfOpen {
    /// For a connection to `listener`.
    pub(super) fn new(listener: &Arc<SocketFile>) -> Arc<Self> {
        Arc::new(Self {
            timer: TimerList::new(timed_out, 0),
            turn: AtomicU64::new(NOT_WAITING),
            timeouts: AtomicU8::new(0),
            listener: Arc::downgrade(listener),
            readiness: listener.listener_readiness.clone(),
            orphan: IrqSafeSpinLock::new(None),
        })
    }

    /// Its place in the order of [`TURNS`], if it is established.
    fn turn(&self) -> Option<u64> {
        match self.turn.load(Ordering::Acquire) {
            NONE_YET | LISTENER_GONE => None,
            turn => Some(turn),
        }
    }

    /// It is in the queue, and waits from now on.
    fn begin(self: &Arc<Self>) {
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

    /// `inet_csk_complete_hashdance`: the handshake is over, and `accept` may return the
    /// connection. What the connection was before, if that is not half-open.
    fn establish(self: &Arc<Self>) -> Result<(), u64> {
        self.turn
            .compare_exchange(NONE_YET, next_turn(), Ordering::AcqRel, Ordering::Acquire)?;
        self.stop_timer();
        self.readiness.set(POLL_IN, 0);
        self.readiness.notify(POLL_IN);
        Ok(())
    }

    /// The client has sent data or a FIN. The caller may hold locks of the client.
    pub(super) fn client_sent(self: &Arc<Self>) {
        if self.turn().is_some() || self.establish() != Err(LISTENER_GONE) {
            return;
        }
        // Nobody listens at the port: a reset.
        let Some(socket) = self.orphan.lock().take() else {
            return;
        };
        TO_RESET.lock().push(socket);
        // SAFETY: a static work, which is never freed. One that is pending finds this
        // socket too.
        let _ = unsafe { schedule_work(&RESET_WORK) };
    }

    /// `reqsk_timer_handler`: the last timeout of `TCP_DEFER_ACCEPT` sends the SYN-ACK once
    /// more, and the client's answer establishes the connection without data.
    fn timeout(self: &Arc<Self>) {
        let timeouts = self.timeouts.load(Ordering::Relaxed).saturating_add(1);
        self.timeouts.store(timeouts, Ordering::Relaxed);
        let Some(listener) = self.listener.upgrade() else {
            return;
        };
        let seconds = listener.options.lock().tcp_defer_accept;
        if timeouts >= secs_to_retrans(seconds.min(i32::MAX as u32) as i32) {
            let _ = self.establish();
        } else if self.turn.load(Ordering::Acquire) == NONE_YET {
            self.arm();
        }
    }

    /// The listener stops, and `socket` is not established: the client does not notice
    /// until it sends something.
    fn leave(self: &Arc<Self>, socket: Arc<SocketFile>) {
        // A connection that nobody accepts holds no port.
        socket.tcp_release_port();
        *self.orphan.lock() = Some(socket);
        let gone = self.turn.compare_exchange(
            NONE_YET,
            LISTENER_GONE,
            Ordering::AcqRel,
            Ordering::Acquire,
        );
        if gone.is_ok() {
            self.stop_timer();
            return;
        }
        // It has been established meanwhile, so it ends with the listener.
        let socket = self.orphan.lock().take();
        drop(socket);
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
    socket: Arc<SocketFile>,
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

/// What a listener has of the connections within the host. Its length and what it gives
/// out are of those that are established (`icsk_accept_queue`); the others wait beside.
#[derive(Debug, Default)]
pub(super) struct AcceptQueue {
    children: VecDeque<Child>,
    /// Whether there may be half-open ones.
    deferring: bool,
}

impl AcceptQueue {
    /// `sk_ack_backlog`.
    pub(super) fn len(&self) -> usize {
        if !self.deferring {
            return self.children.len();
        }
        self.children.iter().filter_map(Child::turn).count()
    }

    pub(super) fn is_empty(&self) -> bool {
        self.children.iter().all(|child| child.turn().is_none())
    }

    /// `reqsk_queue_len`.
    pub(super) fn half_open(&self) -> usize {
        self.children.len() - self.len()
    }

    /// The connection of `socket` to this listener is there, at first perhaps
    /// `half_open`. Whether `accept` may return it.
    pub(super) fn push_back(
        &mut self,
        socket: Arc<SocketFile>,
        half_open: Option<Arc<HalfOpen>>,
    ) -> bool {
        if let Some(half_open) = &half_open {
            self.deferring = true;
            half_open.begin();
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
    pub(super) fn pop_front(&mut self) -> Option<Arc<SocketFile>> {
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
        Some(child.socket)
    }

    /// `inet_csk_listen_stop`.
    pub(super) fn clear(&mut self) {
        for child in self.children.drain(..) {
            match child.half_open {
                Some(half_open) if half_open.turn().is_none() => half_open.leave(child.socket),
                _ => {}
            }
        }
        self.deferring = false;
    }

    /// `tcp_conn_request` for the SYN of a connection that is to wait for data, with
    /// `backlog` connections at most: whether there is a place for it. If not, a SYN
    /// cookie stands for it, and it cannot wait; or the SYN is dropped, which is `None`.
    pub(super) fn has_place_to_wait(&self, backlog: u32) -> Option<bool> {
        let waiting = self.half_open();
        let syncookies = TCP_SYNCOOKIES.load(Ordering::Relaxed);
        if syncookies == 2 || waiting > clamp_backlog(backlog as usize) {
            return (syncookies != 0).then_some(false);
        }
        let most = i64::from(TCP_MAX_SYN_BACKLOG.load(Ordering::Relaxed));
        let last_quarter = most - (waiting as i64) < most >> 2;
        (syncookies != 0 || !last_quarter).then_some(true)
    }
}

impl Drop for AcceptQueue {
    fn drop(&mut self) {
        self.clear();
    }
}

/// What the end of a connection within the host that reads a ring is in
/// `/proc/net/tcp`.
pub(super) enum Entry {
    Socket,
    /// `TCP_NEW_SYN_RECV`.
    Request {
        timeouts: u8,
        expires: u32,
    },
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
                Entry::Request {
                    timeouts: half_open.timeouts.load(Ordering::Relaxed),
                    // `jiffies_delta_to_clock_t`.
                    expires: (jiffies_to_ns(left) / 10_000_000) as u32,
                }
            }
            LISTENER_GONE => Entry::None,
            _ => Entry::Socket,
        }
    }
}

impl Entry {
    /// Its row, `row` being that of the socket (`get_openreq4`).
    pub(super) fn row<A>(self, row: TcbSnapshot<A>) -> Option<TcbSnapshot<A>> {
        const SYN_RECV: u8 = 3;
        match self {
            Self::Socket => Some(row),
            Self::Request { timeouts, expires } => Some(TcbSnapshot {
                row: TcpRow::Request,
                state_code: SYN_RECV,
                rx_queue: 0,
                retrnsmt: u32::from(timeouts),
                timer_active: 1,
                timer_expires: expires,
                inode: 0,
                ..row
            }),
            Self::None => None,
        }
    }
}
