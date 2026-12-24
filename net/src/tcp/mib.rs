// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! The loss-recovery counters of Linux's `TcpExt` MIB
//! (`net->mib.net_statistics`, `/proc/net/netstat`), one set per network
//! namespace. Every event counted here is a loss or a timeout, so a locked
//! map is cheap enough.

use alloc::boxed::Box;
use alloc::collections::BTreeMap;

use narf_lib::sync::IrqSafeSpinLock;

/// A counter; the names are `snmp4_net_list`'s (`net/ipv4/proc.c`).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
#[repr(usize)]
pub enum Mib {
    /// `TCPTimeouts`: retransmission timeouts, of SYNs too.
    Timeouts,
    /// `TCPLossProbes`: tail loss probes sent.
    LossProbes,
    /// `TCPLossProbeRecovery`: probes that repaired a loss.
    LossProbeRecovery,
    /// `TCPRenoRecovery`: fast recoveries without SACK.
    RenoRecovery,
    /// `TCPSackRecovery`: fast recoveries with SACK.
    SackRecovery,
    /// `TCPLostRetransmit`: retransmissions that were lost again.
    LostRetransmit,
    /// `TCPSpuriousRTOs`: timeouts F-RTO found spurious.
    SpuriousRtos,
    /// `TCPFullUndo`: recoveries undone when they ended.
    FullUndo,
    /// `TCPPartialUndo`: recoveries undone by a partial ACK.
    PartialUndo,
    /// `TCPDSACKUndo`: recoveries undone by D-SACKs.
    DsackUndo,
    /// `TCPLossUndo`: timeouts undone.
    LossUndo,
    /// `TCPRenoFailures`: timeouts in Disorder without SACK.
    RenoFailures,
    /// `TCPSackFailures`: timeouts in Disorder with SACK.
    SackFailures,
    /// `TCPLossFailures`: timeouts in Loss after progress.
    LossFailures,
    /// `TCPRenoRecoveryFail`: timeouts in fast recovery without SACK.
    RenoRecoveryFail,
    /// `TCPSackRecoveryFail`: timeouts in fast recovery with SACK.
    SackRecoveryFail,
    /// `TCPAbortOnTimeout`: connections that timed out.
    AbortOnTimeout,
}

/// Number of counters.
pub const COUNT: usize = Mib::AbortOnTimeout as usize + 1;

static TABLE: IrqSafeSpinLock<BTreeMap<u64, Box<[u64; COUNT]>>> =
    IrqSafeSpinLock::new(BTreeMap::new());

/// `__NET_INC_STATS(net, counter)`.
pub(crate) fn inc(net_ns_id: u64, counter: Mib) {
    let mut table = TABLE.lock();
    let set = table
        .entry(net_ns_id)
        .or_insert_with(|| Box::new([0; COUNT]));
    set[counter as usize] = set[counter as usize].wrapping_add(1);
}

/// One counter of namespace `net_ns_id`.
pub fn get(net_ns_id: u64, counter: Mib) -> u64 {
    TABLE
        .lock()
        .get(&net_ns_id)
        .map_or(0, |set| set[counter as usize])
}

/// The namespace is gone, and its counters with it.
pub(crate) fn remove_namespace(net_ns_id: u64) {
    TABLE.lock().remove(&net_ns_id);
}
