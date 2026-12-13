// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Related Linux source: net/mac80211/tx.c (TX queue eligibility). See LICENSES.md.

//! Queue readiness shared by schedulers and device drivers.

#![no_std]

/// A device's current readiness for queues identified by the caller's key.
pub trait QueueReadiness<K> {
    /// Whether the scheduler may take work from this queue now. Keep the
    /// query nonblocking. The driver reserves credit at submission and owns
    /// completion.
    fn can_dequeue(&self, queue: K) -> bool;
}
