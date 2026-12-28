// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Related Linux source: include/net/netns/ipv4.h, net/ipv4/tcp_ipv4.c
// (tcp_sk_init, tcp_set_hashinfo) of v6.17.
// Linux kernel credits: see LICENSES.md.

//! `net.ipv4.tcp_*` about the window that a connection offers, about its ACKs and about
//! the wait after its end, of which each network namespace has its own values. A
//! connection keeps the [`Namespace`] it is in, so that a segment takes no lock to read
//! them.

use alloc::collections::BTreeMap;
use core::ops::Deref;
use core::sync::atomic::{AtomicU32, AtomicU64, Ordering};

use crate::sync::SharedRegistryLock;
use crate::tcb_arena::TcbArc;

/// The values of one namespace. Their names are those of the files without `tcp_`.
#[derive(Debug)]
pub struct Tunables {
    /// Not 0, a window with a scale may become smaller than what was offered before,
    /// down to the memory that is there.
    pub shrink_window: AtomicU32,
    /// Not 0, a peer that offers no window scale is offered 32767 bytes at most: it may
    /// take the field for a signed number.
    pub workaround_signed_windows: AtomicU32,
    /// A connection starts with a window that leaves `1 / 2^app_win` of the buffer to what
    /// waits for the application, and a segment at least; 0 has it be the whole buffer.
    pub app_win: AtomicU32,
    /// How many connections may wait in TIME-WAIT, or without a socket in FIN-WAIT-2.
    /// Linux compares it as an unsigned number, so a negative one is no limit.
    pub max_tw_buckets: AtomicU32,
    /// Not 0, a reset does not end TIME-WAIT (RFC 1337).
    pub rfc1337: AtomicU32,
    /// Whether a new connection from here may take over the ends of one in TIME-WAIT:
    /// 0 not, 1 it may, 2 on the loopback device alone.
    pub tw_reuse: AtomicU32,
    /// How long that one has waited then, in milliseconds.
    pub tw_reuse_delay: AtomicU32,
    /// How often in a row data of ours follows the peer's at once until a connection is
    /// taken for an interactive one, whose ACKs wait for the next answer.
    pub pingpong_thresh: AtomicU32,
    /// The longest that an ACK for data past a gap waits for more of it, in nanoseconds.
    pub comp_sack_delay_ns: AtomicU64,
    /// How much later its timer may fire, to go with another.
    pub comp_sack_slack_ns: AtomicU64,
    /// How many segments past a gap one ACK stands for at most; 0 has each acknowledged.
    pub comp_sack_nr: AtomicU32,
}

/// `max_tw_buckets` of a new namespace.
static MAX_TW_BUCKETS: AtomicU32 = AtomicU32::new(4096);

/// The machine's memory is known, and with it how many connections may wait in each
/// namespace.
pub(super) fn set_max_tw_buckets(buckets: u32) {
    MAX_TW_BUCKETS.store(buckets, Ordering::Relaxed);
    INITIAL.max_tw_buckets.store(buckets, Ordering::Relaxed);
}

impl Tunables {
    /// `tcp_sk_init`.
    const fn defaults(max_tw_buckets: u32) -> Self {
        Self {
            shrink_window: AtomicU32::new(0),
            workaround_signed_windows: AtomicU32::new(0),
            app_win: AtomicU32::new(31),
            max_tw_buckets: AtomicU32::new(max_tw_buckets),
            rfc1337: AtomicU32::new(0),
            tw_reuse: AtomicU32::new(2),
            tw_reuse_delay: AtomicU32::new(1000),
            pingpong_thresh: AtomicU32::new(1),
            comp_sack_delay_ns: AtomicU64::new(1_000_000),
            comp_sack_slack_ns: AtomicU64::new(100_000),
            comp_sack_nr: AtomicU32::new(44),
        }
    }

    /// Those of a namespace that is made now.
    fn new() -> Self {
        Self::defaults(MAX_TW_BUCKETS.load(Ordering::Relaxed))
    }
}

/// The initial namespace's.
pub static INITIAL: Tunables = Tunables::defaults(4096);

/// Those of the other namespaces, by id, once something asked for them.
static PRIVATE: SharedRegistryLock<BTreeMap<u64, TcbArc<Tunables>>> =
    SharedRegistryLock::new(BTreeMap::new());

/// The [`Tunables`] of one namespace.
#[derive(Clone, Debug)]
pub enum Namespace {
    Initial,
    Private(TcbArc<Tunables>),
}

impl Deref for Namespace {
    type Target = Tunables;

    #[inline]
    fn deref(&self) -> &Tunables {
        match self {
            Self::Initial => &INITIAL,
            Self::Private(tunables) => tunables,
        }
    }
}

/// The values of namespace `net_ns_id`.
pub fn of(net_ns_id: u64) -> Namespace {
    if net_ns_id == 0 {
        return Namespace::Initial;
    }
    let mut namespaces = PRIVATE.lock();
    let tunables = namespaces
        .entry(net_ns_id)
        .or_insert_with(|| TcbArc::new(Tunables::new()));
    Namespace::Private(tunables.clone())
}

/// Namespace `net_ns_id` is gone.
pub fn remove_namespace(net_ns_id: u64) {
    let old = PRIVATE.lock().remove(&net_ns_id);
    // Freed without the lock.
    drop(old);
}

/// The values of the initial namespace back where they start. Test-only.
pub fn __reset_for_test() {
    let new = Tunables::new();
    for (value, default) in [
        (&INITIAL.shrink_window, &new.shrink_window),
        (
            &INITIAL.workaround_signed_windows,
            &new.workaround_signed_windows,
        ),
        (&INITIAL.app_win, &new.app_win),
        (&INITIAL.max_tw_buckets, &new.max_tw_buckets),
        (&INITIAL.rfc1337, &new.rfc1337),
        (&INITIAL.tw_reuse, &new.tw_reuse),
        (&INITIAL.tw_reuse_delay, &new.tw_reuse_delay),
        (&INITIAL.pingpong_thresh, &new.pingpong_thresh),
        (&INITIAL.comp_sack_nr, &new.comp_sack_nr),
    ] {
        value.store(default.load(Ordering::Relaxed), Ordering::Relaxed);
    }
    for (value, default) in [
        (&INITIAL.comp_sack_delay_ns, &new.comp_sack_delay_ns),
        (&INITIAL.comp_sack_slack_ns, &new.comp_sack_slack_ns),
    ] {
        value.store(default.load(Ordering::Relaxed), Ordering::Relaxed);
    }
}
