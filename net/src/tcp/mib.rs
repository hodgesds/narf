// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! The loss-recovery counters of Linux's `TcpExt` MIB
//! (`net->mib.net_statistics`, `/proc/net/netstat`), one set per network
//! namespace. Every event counted here is a loss or a timeout, so a locked
//! map is cheap enough.

use alloc::boxed::Box;
use alloc::collections::BTreeMap;
use alloc::vec::Vec;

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
];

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
        inc(NS, Mib::Timeouts);
        inc(NS, Mib::AbortOnTimeout);
        inc(NS, Mib::AbortOnTimeout);
        inc(NS, Mib::SpuriousRtos);
        let seen = [
            named("TCPTimeouts"),
            named("TCPAbortOnTimeout"),
            named("TCPSpuriousRTOs"),
            named("TCPLossUndo"),
        ];
        let other = get(NS - 1, Mib::Timeouts);
        remove_namespace(NS);
        narf_kernel_test::kt_assert_eq!(seen, [Some(1), Some(2), Some(1), Some(0)]);
        narf_kernel_test::kt_assert_eq!(other, 0);
        narf_kernel_test::kt_assert_eq!(get(NS, Mib::Timeouts), 0);
        narf_kernel_test::TestResult::Pass
    }
    narf_kernel_test::kernel_test_in!("net/tcp/mib", counters_are_per_namespace_and_named);
}
