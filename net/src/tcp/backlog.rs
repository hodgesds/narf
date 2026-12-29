// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Related Linux source: include/net/sock.h (sk_acceptq_added, sk_acceptq_removed,
// sk_acceptq_is_full), include/net/request_sock.h (reqsk_queue_added,
// reqsk_queue_removed), include/net/inet_connection_sock.h
// (inet_csk_reqsk_queue_is_full) of v7.4.
// Linux kernel credits: see LICENSES.md.

//! How many connections wait at a listener, wherever they come from.
//!
//! The stack has those from other hosts ([`Tcb::accept_queue`],
//! [`Tcb::syn_queue_len`]). One from within the host has no segments: the socket layer
//! keeps it, and counts it in the [`WithinHost`] that it shares with the listener. The
//! backlog of listen(2) is for all of them together, and so is what a listing shows.

use core::ops::Add;
use core::sync::atomic::{AtomicU32, Ordering};

use narf_lib::sysctl::tcp::Tunables;
use narf_lib::tcb_arena::TcbArc;

use super::core::{lookup_tcb, Tcb};
use super::defer::SynAckTimer;
use super::mib::{self, Mib};

/// The connections of a listener that `accept` has not returned.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Waiting {
    /// `sk_ack_backlog`: those that `accept` may return.
    pub established: usize,
    /// `reqsk_queue_len`: the half-open ones, and of these those whose SYN-ACK has not
    /// timed out yet (`reqsk_queue_len_young`).
    pub half_open: usize,
    pub young: usize,
}

impl Add for Waiting {
    type Output = Self;

    fn add(self, other: Self) -> Self {
        Self {
            established: self.established + other.established,
            half_open: self.half_open + other.half_open,
            young: self.young + other.young,
        }
    }
}

/// A listener of namespace `net_ns_id` has dropped `count` SYNs of a connection within the
/// host, or what completes one (`tcp_listendrop`), with `overflow` because its accept queue
/// was full.
pub fn dropped(net_ns_id: u64, overflow: bool, count: u32) {
    if overflow {
        mib::add(net_ns_id, Mib::ListenOverflows, count);
    }
    mib::add(net_ns_id, Mib::ListenDrops, count);
}

/// Those of the connections within the host.
#[derive(Debug, Default)]
pub struct WithinHost {
    established: AtomicU32,
    half_open: AtomicU32,
    young: AtomicU32,
    /// `sk_max_ack_backlog` of the listener.
    backlog: AtomicU32,
    /// The listener in the stack for the same port, 0 for none.
    listener: AtomicU32,
}

impl WithinHost {
    /// The backlog that listen(2) gives, limited already.
    pub fn set_backlog(&self, backlog: u32) {
        self.backlog.store(backlog, Ordering::Relaxed);
    }

    /// All that wait at the listener, with those from other hosts. The caller has not
    /// locked it.
    pub fn all(&self) -> Waiting {
        let elsewhere = match self.listener.load(Ordering::Relaxed) {
            0 => Waiting::default(),
            id => waiting_from_elsewhere(id),
        };
        elsewhere + self.waiting()
    }

    /// `sk_acceptq_is_full`, as [`Self::all`].
    pub fn is_full(&self) -> bool {
        self.all().established > self.backlog.load(Ordering::Relaxed) as usize
    }

    /// The timer of the SYN-ACKs of a listener of namespace settings `ctl`, whose
    /// `TCP_SYNCNT` is `syncnt` and which waits for data for `defer_accept` timeouts. As
    /// [`Self::all`].
    pub fn synack_timer(&self, syncnt: u8, ctl: &Tunables, defer_accept: u8) -> SynAckTimer {
        let backlog = self.backlog.load(Ordering::Relaxed) as usize;
        SynAckTimer::new(syncnt, ctl, backlog, self.all(), defer_accept)
    }

    fn waiting(&self) -> Waiting {
        let of = |count: &AtomicU32| count.load(Ordering::Relaxed) as usize;
        Waiting {
            established: of(&self.established),
            half_open: of(&self.half_open),
            young: of(&self.young),
        }
    }

    /// `sk_acceptq_added`: one more is there for `accept`.
    pub fn added(&self) {
        self.established.fetch_add(1, Ordering::Relaxed);
    }

    /// `sk_acceptq_removed`.
    pub fn removed(&self) {
        self.established.fetch_sub(1, Ordering::Relaxed);
    }

    /// `reqsk_queue_added`: one more is half-open.
    pub fn requested(&self) {
        self.half_open.fetch_add(1, Ordering::Relaxed);
        self.young.fetch_add(1, Ordering::Relaxed);
    }

    /// The SYN-ACK of a half-open one has timed out for the first time.
    pub fn aged(&self) {
        self.young.fetch_sub(1, Ordering::Relaxed);
    }

    /// `reqsk_queue_removed`: a half-open one, which may still be `young`, is not that any
    /// more.
    pub fn request_over(&self, young: bool) {
        if young {
            self.aged();
        }
        self.half_open.fetch_sub(1, Ordering::Relaxed);
    }
}

/// The connections from other hosts at the listener `l`.
fn from_elsewhere(l: &Tcb) -> Waiting {
    Waiting {
        established: l.accept_queue.len(),
        half_open: l.syn_queue_len,
        young: l.syn_queue_young,
    }
}

/// All that wait at the listener `l`.
pub(super) fn at(l: &Tcb) -> Waiting {
    let within = l.within_host.as_ref();
    from_elsewhere(l) + within.map(|within| within.waiting()).unwrap_or_default()
}

/// The connections from other hosts at the listener `id`, none if it is gone.
fn waiting_from_elsewhere(id: u32) -> Waiting {
    lookup_tcb(id)
        .map(|listener| from_elsewhere(&listener.lock()))
        .unwrap_or_default()
}

/// The socket of the listener `id` counts the connections within the host in `within`.
pub fn share(id: u32, within: TcbArc<WithinHost>) {
    within.listener.store(id, Ordering::Relaxed);
    if let Some(listener) = lookup_tcb(id) {
        let before = listener.lock().within_host.replace(within);
        drop(before);
    }
}

#[cfg(any(test, feature = "kernel-test"))]
mod tests {
    use narf_kernel_test::{kernel_test_in, kt_assert, kt_assert_eq, TestResult};

    use super::super::core::{self as tcp_core, __with_tcb, __with_tcb_mut, listen, snapshot_in};
    use super::*;

    /// A listener counts the connections within the host with its own, in every state of
    /// theirs, and a listing shows the sum.
    fn connections_within_the_host_count() -> TestResult {
        tcp_core::__reset_for_test();
        let Ok(id) = listen([10, 0, 141, 1], 7_811, 4) else {
            return TestResult::Fail("setup: listen failed");
        };
        let within = TcbArc::new(WithinHost::default());
        share(id, within.clone());
        __with_tcb_mut(id, |l| {
            l.accept_queue.extend([u32::MAX - 1, u32::MAX]);
            (l.syn_queue_len, l.syn_queue_young) = (3, 1);
        });
        let all = || __with_tcb(id, at).map(|w| (w.established, w.half_open, w.young));
        for _ in 0..3 {
            within.requested();
        }
        kt_assert_eq!(all(), Some((2, 6, 4)));
        // The first one times out, and is established by its data; the second one is at once.
        within.aged();
        within.request_over(false);
        within.added();
        within.request_over(true);
        within.added();
        kt_assert_eq!(all(), Some((4, 4, 2)));
        let shown = snapshot_in(0).into_iter().find(|row| row.id == id);
        kt_assert_eq!(shown.map(|row| row.rx_queue), Some(4));
        within.removed();
        kt_assert_eq!(all(), Some((3, 4, 2)));
        kt_assert_eq!(__with_tcb(id, at), Some(within.all()));
        // Full is one more than the backlog.
        within.set_backlog(3);
        kt_assert!(!within.is_full());
        within.set_backlog(2);
        kt_assert!(within.is_full());
        tcp_core::__reset_for_test();
        TestResult::Pass
    }
    kernel_test_in!("net/tcp/backlog", connections_within_the_host_count);
}
