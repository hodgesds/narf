// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Related Linux source: include/uapi/linux/snmp.h (TCP_MIB_*), net/ipv4/proc.c
// (snmp4_tcp_list) of v7.4.
// Linux kernel credits: see LICENSES.md.

//! The counters of the `Tcp` line of `/proc/net/snmp` (`net->mib.tcp_statistics`).
//!
//! They are part of a namespace's [`Tunables`](super::tcp::Tunables), of which each
//! connection holds a reference, so that counting a segment takes no lock.

use core::sync::atomic::{AtomicU64, Ordering};

/// A counter, by its name in the file. `CurrEstab` is none: it is how many
/// connections there are in two states, and is found by looking at them.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TcpMib {
    /// Connections opened from here.
    ActiveOpens,
    /// Connections that a listener's peer completed.
    PassiveOpens,
    /// Opens that ended before the connection was established.
    AttemptFails,
    /// Established connections that ended without an orderly close.
    EstabResets,
    /// Segments that came in, bad ones too.
    InSegs,
    /// Segments sent, but for those that only repeat data.
    OutSegs,
    /// Segments sent again.
    RetransSegs,
    /// Segments that came in with an error.
    InErrs,
    /// Resets sent.
    OutRsts,
    /// Segments with a wrong checksum, which are in `InErrs` too.
    InCsumErrors,
}

const COUNT: usize = TcpMib::InCsumErrors as usize + 1;

/// One of each [`TcpMib`].
#[derive(Debug)]
pub struct TcpCounters([AtomicU64; COUNT]);

impl TcpCounters {
    pub(super) const fn new() -> Self {
        Self([const { AtomicU64::new(0) }; COUNT])
    }

    #[inline]
    pub fn add(&self, counter: TcpMib, n: u32) {
        self.0[counter as usize].fetch_add(u64::from(n), Ordering::Relaxed);
    }

    /// `TCP_INC_STATS`.
    #[inline]
    pub fn count(&self, counter: TcpMib) {
        self.add(counter, 1);
    }

    pub fn get(&self, counter: TcpMib) -> u64 {
        self.0[counter as usize].load(Ordering::Relaxed)
    }
}
