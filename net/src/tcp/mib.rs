// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! The loss-recovery counters of Linux's `TcpExt` MIB
//! (`net->mib.net_statistics`, `/proc/net/netstat`), one set per network
//! namespace. Every event counted here is a loss or a timeout, so a locked
//! map is cheap enough.

use crate::tcb_map::TcbMap;
use alloc::boxed::Box;
use alloc::vec::Vec;

use narf_lib::sync::IrqSafeSpinLock;

use super::core::Tcb;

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
    /// `TCPSACKReneging`: receivers that dropped data they had SACKed.
    SackReneging,
    /// `TCPSACKReorder`: reordering that SACKs showed.
    SackReorder,
    /// `TCPRenoReorder`: reordering that duplicate ACKs showed.
    RenoReorder,
    /// `TCPTSReorder`: reordering that an echoed timestamp showed.
    TsReorder,
    /// `TCPFastRetrans`: segments resent outside Loss.
    FastRetrans,
    /// `TCPSlowStartRetrans`: segments resent in Loss after the first.
    SlowStartRetrans,
    /// `DelayedACKLost`: segments that arrived although they had been
    /// acknowledged.
    DelayedAckLost,
    /// `TCPDSACKOldSent`: D-SACKs sent for data below RCV.NXT.
    DsackOldSent,
    /// `TCPDSACKOfoSent`: D-SACKs sent for data held out of order.
    DsackOfoSent,
    /// `TCPDSACKRecv`: D-SACKs for data below the cumulative ACK.
    DsackRecv,
    /// `TCPDSACKOfoRecv`: D-SACKs for data above it.
    DsackOfoRecv,
    /// `TCPDSACKIgnoredDubious`: D-SACKs for more than was resent.
    DsackIgnoredDubious,
    /// `TCPDSACKRecvSegs`: segments D-SACKs reported.
    DsackRecvSegs,
    /// `TCPSpuriousRtxHostQueues`: retransmissions left out because the
    /// device still had the segment.
    SpuriousRtxHostQueues,
    /// `TCPRetransFail`: retransmissions the device refused.
    RetransFail,
    /// `TCPSynRetrans`: SYNs and SYN-ACKs resent.
    SynRetrans,
    /// `TCPKeepAlive`: keepalive probes sent.
    KeepAlive,
    /// `TCPWinProbe`: probes of a closed window sent.
    WinProbe,
    /// `TcpTimeoutRehash`: timeouts that gave a connection another flow label.
    TimeoutRehash,
}

/// Number of counters.
pub const COUNT: usize = Mib::TimeoutRehash as usize + 1;

/// Their names in `/proc/net/netstat`, in the order of [`Mib`].
const NAMES: [&str; COUNT] = [
    "TCPTimeouts",
    "TCPLossProbes",
    "TCPLossProbeRecovery",
    "TCPRenoRecovery",
    "TCPSackRecovery",
    "TCPLostRetransmit",
    "TCPSpuriousRTOs",
    "TCPFullUndo",
    "TCPPartialUndo",
    "TCPDSACKUndo",
    "TCPLossUndo",
    "TCPRenoFailures",
    "TCPSackFailures",
    "TCPLossFailures",
    "TCPRenoRecoveryFail",
    "TCPSackRecoveryFail",
    "TCPAbortOnTimeout",
    "TCPSACKReneging",
    "TCPSACKReorder",
    "TCPRenoReorder",
    "TCPTSReorder",
    "TCPFastRetrans",
    "TCPSlowStartRetrans",
    "DelayedACKLost",
    "TCPDSACKOldSent",
    "TCPDSACKOfoSent",
    "TCPDSACKRecv",
    "TCPDSACKOfoRecv",
    "TCPDSACKIgnoredDubious",
    "TCPDSACKRecvSegs",
    "TCPSpuriousRtxHostQueues",
    "TCPRetransFail",
    "TCPSynRetrans",
    "TCPKeepAlive",
    "TCPWinProbe",
    "TcpTimeoutRehash",
];

static TABLE: IrqSafeSpinLock<TcbMap<u64, Box<[u64; COUNT]>>> = IrqSafeSpinLock::new(TcbMap::new());

/// `__NET_ADD_STATS(sock_net(sk), counter, n)`. A timer may still run for a
/// connection that was removed, and its namespace with it: nothing is counted
/// then, or the namespace's counters would come back and stay.
pub(crate) fn count(t: &Tcb, counter: Mib, n: u32) {
    if !t.removed {
        add(t.net_ns_id, counter, n);
    }
}

fn add(net_ns_id: u64, counter: Mib, n: u32) {
    let mut table = TABLE.lock();
    let set = table
        .entry(net_ns_id)
        .or_insert_with(|| Box::new([0; COUNT]));
    set[counter as usize] = set[counter as usize].wrapping_add(u64::from(n));
}

/// One counter of namespace `net_ns_id`.
pub fn get(net_ns_id: u64, counter: Mib) -> u64 {
    TABLE
        .lock()
        .get(&net_ns_id)
        .map_or(0, |set| set[counter as usize])
}

/// Every counter of namespace `net_ns_id` with its name.
pub fn snapshot(net_ns_id: u64) -> Vec<(&'static str, u64)> {
    let table = TABLE.lock();
    let set = table.get(&net_ns_id);
    NAMES
        .iter()
        .enumerate()
        .map(|(i, name)| (*name, set.map_or(0, |set| set[i])))
        .collect()
}

/// The namespace is gone, and its counters with it.
pub(crate) fn remove_namespace(net_ns_id: u64) {
    TABLE.lock().remove(&net_ns_id);
}

#[cfg(any(test, feature = "kernel-test"))]
mod tests {
    use super::*;

    /// A counter shows under its own name, in its own namespace.
    fn counters_are_per_namespace_and_named() -> narf_kernel_test::TestResult {
        // Not a namespace any test creates.
        const NS: u64 = u64::MAX - 7;
        let named = |name: &str| {
            snapshot(NS)
                .iter()
                .find(|(n, _)| *n == name)
                .map(|(_, value)| *value)
        };
        add(NS, Mib::Timeouts, 1);
        add(NS, Mib::AbortOnTimeout, 1);
        add(NS, Mib::AbortOnTimeout, 1);
        add(NS, Mib::SpuriousRtos, 3);
        let seen = [
            named("TCPTimeouts"),
            named("TCPAbortOnTimeout"),
            named("TCPSpuriousRTOs"),
            named("TCPLossUndo"),
        ];
        let other = get(NS - 1, Mib::Timeouts);
        remove_namespace(NS);
        narf_kernel_test::kt_assert_eq!(seen, [Some(1), Some(2), Some(3), Some(0)]);
        narf_kernel_test::kt_assert_eq!(other, 0);
        narf_kernel_test::kt_assert_eq!(get(NS, Mib::Timeouts), 0);
        narf_kernel_test::TestResult::Pass
    }
    narf_kernel_test::kernel_test_in!("net/tcp/mib", counters_are_per_namespace_and_named);
}
