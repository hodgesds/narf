// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Related Linux source: net/ipv4/tcp_minisocks.c (tcp_time_wait),
// net/ipv4/inet_timewait_sock.c (inet_twsk_alloc, __inet_twsk_schedule) of v6.17.
// Linux kernel credits: see LICENSES.md.

//! How many connections a network namespace keeps after their end, in TIME-WAIT or
//! without a socket in FIN-WAIT-2 (`net.ipv4.tcp_max_tw_buckets`).

use core::sync::atomic::Ordering;

use narf_lib::sysctl::tcp::Namespace;
use narf_scheduler::narf_time;

use super::core::{Tcb, TIME_WAIT_NS};
use super::metrics;
use super::mib::{self, Mib};

/// A connection's place among those that its namespace keeps
/// (`tcp_death_row.tw_refcount`). It is free again when this is dropped.
#[derive(Debug)]
pub struct Place(Namespace);

impl Place {
    /// `inet_twsk_alloc`, which fails with `tcp_max_tw_buckets` connections kept.
    fn take(ctl: &Namespace) -> Option<Self> {
        let most = ctl.max_tw_buckets.unsigned();
        ctl.tw_count
            .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |kept| {
                (kept < most).then_some(kept + 1)
            })
            .ok()?;
        Some(Self(ctl.clone()))
    }
}

impl Drop for Place {
    fn drop(&mut self) {
        self.0.tw_count.fetch_sub(1, Ordering::Relaxed);
    }
}

/// `tcp_time_wait`: keep the connection for `ns` from now. Without a place for it it
/// ends at once.
pub(super) fn begin(t: &mut Tcb, ns: u64) {
    /// `4 * HZ`.
    const SHORT_NS: u64 = 4_000_000_000;
    if t.tw_place.is_none() {
        metrics::update(t);
        t.tw_place = Place::take(&t.ctl);
        let counter = match &t.tw_place {
            None => Mib::TimeWaitOverflow,
            Some(_) if ns <= SHORT_NS => Mib::TimeWaitKilled,
            Some(_) => Mib::TimeWaited,
        };
        mib::count(t, counter, 1);
    }
    let ns = if t.tw_place.is_some() { ns } else { 0 };
    t.time_wait_deadline_cycles = narf_time::now_cycles()
        .wrapping_add(narf_time::ns_to_cycles(ns))
        .max(1);
    t.tcp_timer_reduce();
}

/// `inet_twsk_reschedule`: the 2*MSL of TIME-WAIT start over.
pub(super) fn restart(t: &mut Tcb) {
    begin(t, TIME_WAIT_NS);
}
