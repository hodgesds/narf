// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Related Linux source: net/ipv4/tcp_timer.c (tcp_retransmit_timer, tcp_write_timeout),
// net/ipv4/tcp_input.c (tcp_conn_request) of v7.4.
// Linux kernel credits: see LICENSES.md.

//! The SYNs of a connect(2) to a listener of this host whose accept queue is full.
//!
//! No segments go from one socket of the host to another. While such a call waits for room
//! it looks for it more often than a SYN would be sent again, but the listener counts a
//! drop for each of these SYNs and no more.

use core::sync::atomic::{AtomicU32, AtomicU64, Ordering};

use narf_net::tcp::recovery::syns_within;
use narf_scheduler::narf_time::monotonic_ns;

use super::SocketFile;

#[derive(Debug, Default)]
pub(super) struct SynWait {
    /// When the first one went out, 0 for none.
    since_ns: AtomicU64,
    /// How many the listener has dropped.
    dropped: AtomicU32,
}

impl SocketFile {
    /// A connect(2) begins, and does not go on after a wait.
    pub(crate) fn syn_wait_begins(&self) {
        self.syn_wait.since_ns.store(0, Ordering::Relaxed);
    }

    /// The listener drops what this socket sends it: how many SYNs these are since the last
    /// time.
    pub(super) fn syns_to_drop(&self) -> u32 {
        let wait = &self.syn_wait;
        let now = monotonic_ns().max(1);
        let sent = match wait.since_ns.load(Ordering::Relaxed) {
            0 => {
                wait.since_ns.store(now, Ordering::Relaxed);
                wait.dropped.store(0, Ordering::Relaxed);
                1
            }
            since => {
                let elapsed = now.saturating_sub(since);
                syns_within(elapsed, self.tcp_syncnt(), &self.tcp_sysctls())
            }
        };
        sent.saturating_sub(wait.dropped.swap(sent, Ordering::Relaxed))
    }
}

#[cfg(feature = "kernel-test")]
mod tests {
    use narf_kernel_test::{kernel_test_in, kt_assert_eq, TestResult};

    use super::super::{AF_INET, SOCK_STREAM};
    use super::*;

    /// A waiting connect(2) that looks for room again and again has each SYN of its time
    /// dropped once: the first at once, the next ones after a second each.
    fn each_syn_is_dropped_once() -> TestResult {
        let socket = SocketFile::new(AF_INET, SOCK_STREAM);
        socket.syn_wait_begins();
        kt_assert_eq!([socket.syns_to_drop(), socket.syns_to_drop()], [1, 0]);
        let started = monotonic_ns().saturating_sub(3_500_000_000).max(1);
        socket.syn_wait.since_ns.store(started, Ordering::Relaxed);
        kt_assert_eq!([socket.syns_to_drop(), socket.syns_to_drop()], [3, 0]);
        // Another call.
        socket.syn_wait_begins();
        kt_assert_eq!([socket.syns_to_drop(), socket.syns_to_drop()], [1, 0]);
        socket.unregister();
        TestResult::Pass
    }
    kernel_test_in!("userspace/tcp_connect", each_syn_is_dropped_once);
}
