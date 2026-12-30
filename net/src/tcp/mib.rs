// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! The counters of Linux's `TcpExt` MIB that TCP keeps
//! (`net->mib.net_statistics`, `/proc/net/netstat`), one set per network
//! namespace.

use crate::tcb_map::TcbMap;
use alloc::boxed::Box;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, Ordering};

use narf_lib::sync::IrqSafeSpinLock;

use super::core::Tcb;

/// A counter; the names are `snmp4_net_list`'s (`net/ipv4/proc.c`).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
#[repr(usize)]
pub enum Mib {
    /// `SyncookiesSent`: SYN-ACKs sent with a cookie.
    SyncookiesSent,
    /// `SyncookiesRecv`: ACKs that returned a cookie of ours.
    SyncookiesRecv,
    /// `SyncookiesFailed`: ACKs looked at for a cookie that returned none.
    SyncookiesFailed,
    /// `EmbryonicRsts`: half-open connections ended by a reset.
    EmbryonicRsts,
    /// `TW`: connections that began to wait for the end of their segments, or of
    /// their peer (`tcp::tw`).
    TimeWait,
    /// `TWRecycled`: those whose ends a new connection from here took over.
    TimeWaitRecycled,
    /// `TWKilled`: those that wait for four seconds at most.
    TimeWaitKilled,
    /// `PAWSActive`: answers to our SYN that echo a timestamp it did not
    /// carry.
    PawsActive,
    /// `PAWSEstab`: segments that failed PAWS and were answered.
    PawsEstab,
    /// `BeyondWindow`: segments with a sequence number past the advertised
    /// window.
    BeyondWindow,
    /// `TSEcrRejected`: answers to our SYN-ACK that echo a timestamp it did
    /// not carry.
    TsecrRejected,
    /// `PAWSOldAck`: ACKs without data, repeated or late, that failed PAWS.
    PawsOldAck,
    /// `PAWSTimewait`: segments for a TIME-WAIT connection that failed PAWS.
    PawsTimewait,
    /// `ListenOverflows`: times the accept queue had no room.
    ListenOverflows,
    /// `ListenDrops`: connection requests a listener dropped, for that or
    /// another reason.
    ListenDrops,
    /// `TCPMinTTLDrop`: segments with a lower TTL or hop limit than the socket
    /// asks for.
    MinTtlDrop,
    /// `TCPReqQFullDoCookies`: SYNs answered with a cookie because of the SYN
    /// queue or `net.ipv4.tcp_syncookies` = 2.
    ReqQFullDoCookies,
    /// `TCPReqQFullDrop`: SYNs dropped because the SYN queue was full and
    /// cookies are off.
    ReqQFullDrop,
    /// `TCPDeferAcceptDrop`: answers without data that `TCP_DEFER_ACCEPT` held
    /// back.
    DeferAcceptDrop,
    /// `TCPZeroWindowDrop`: segments dropped because the window was closed.
    ZeroWindowDrop,
    /// `TCPFromZeroWindowAdv`: windows offered after a closed one.
    FromZeroWindowAdv,
    /// `TCPToZeroWindowAdv`: closed windows after an open one.
    ToZeroWindowAdv,
    /// `TCPWantZeroWindowAdv`: times the window would have been closed, had it not
    /// been offered before.
    WantZeroWindowAdv,
    /// `TCPOFOQueue`: segments queued past a gap.
    OfoQueue,
    /// `TCPOFOMerge`: pieces past a gap dropped because others hold their
    /// bytes.
    OfoMerge,
    /// `TCPRcvCollapsed`: pieces past a gap joined to the one before, for want
    /// of room.
    RcvCollapsed,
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
    /// `TCPAbortOnData`: connections reset for data that nobody reads any more, or
    /// by a `close` that does not linger.
    AbortOnData,
    /// `TCPAbortOnClose`: connections reset by a `close` with data left to read.
    AbortOnClose,
    /// `TCPAbortOnLinger`: connections in FIN-WAIT-2 reset by a `close`, because
    /// of `TCP_LINGER2`.
    AbortOnLinger,
    /// `TCPTimeWaitOverflow`: connections that did not get to wait, because of
    /// `net.ipv4.tcp_max_tw_buckets`.
    TimeWaitOverflow,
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
    /// `DelayedACKs`: ACKs that the delayed-ACK timer sent.
    DelayedAcks,
    /// `TCPAckCompressed`: ACKs for data past a gap that one for later data replaced.
    AckCompressed,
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
    /// `TCPChallengeACK`: challenge ACKs sent (RFC 5961).
    ChallengeAck,
    /// `TCPSYNChallenge`: SYNs on an open connection that called for one.
    SynChallenge,
    /// `TCPACKSkippedSynRecv`: answers to a segment for a half-open child
    /// that `net.ipv4.tcp_invalid_ratelimit` held back.
    AckSkippedSynRecv,
    /// `TCPACKSkippedPAWS`: those to one that failed PAWS.
    AckSkippedPaws,
    /// `TCPACKSkippedSeq`: those to a sequence number out of the window.
    AckSkippedSeq,
    /// `TCPACKSkippedFinWait2`: those in FIN-WAIT-2 without a socket.
    AckSkippedFinWait2,
    /// `TCPACKSkippedTimeWait`: those in TIME-WAIT.
    AckSkippedTimeWait,
    /// `TCPACKSkippedChallenge`: challenge ACKs held back.
    AckSkippedChallenge,
    /// `TCPSpuriousRtxHostQueues`: retransmissions left out because the
    /// device still had the segment.
    SpuriousRtxHostQueues,
    /// `TCPAutoCorking`: short writes held for the next one while earlier segments
    /// were in the device.
    AutoCorking,
    /// `TCPHystartTrainDetect`: slow starts that ended because the ACKs came for so long
    /// without a pause (`tcp::cubic`).
    HystartTrainDetect,
    /// `TCPHystartTrainCwnd`: the windows of these connections, in segments.
    HystartTrainCwnd,
    /// `TCPHystartDelayDetect`: those that ended because the round trip became longer.
    HystartDelayDetect,
    /// `TCPHystartDelayCwnd`: the windows of these.
    HystartDelayCwnd,
    /// `TCPMTUPFail`: larger segments that did not get through (`tcp::mtu_probe`).
    MtuProbeFail,
    /// `TCPMTUPSuccess`: those that did.
    MtuProbeSuccess,
    /// `TCPMigrateReqSuccess`: connections that another listener took over from one
    /// that stopped (`tcp::migrate`).
    MigrateReqSuccess,
    /// `TCPMigrateReqFailure`: those for which it had stopped as well.
    MigrateReqFailure,
    /// `TCPRetransFail`: retransmissions the device refused.
    RetransFail,
    /// `TCPSynRetrans`: SYNs and SYN-ACKs resent.
    SynRetrans,
    /// `TCPKeepAlive`: keepalive probes sent.
    KeepAlive,
    /// `TCPWinProbe`: probes of a closed window sent.
    WinProbe,
    /// `TcpTimeoutRehash`: timeouts after which a connection took another transmit hash
    /// (`tcp::txhash`).
    TimeoutRehash,
    /// `TcpDuplicateDataRehash`: those that it took since its ACKs did not arrive.
    DuplicateDataRehash,
}

/// Number of counters.
pub const COUNT: usize = Mib::DuplicateDataRehash as usize + 1;

/// Their names in `/proc/net/netstat`, in the order of [`Mib`].
const NAMES: [&str; COUNT] = [
    "SyncookiesSent",
    "SyncookiesRecv",
    "SyncookiesFailed",
    "EmbryonicRsts",
    "TW",
    "TWRecycled",
    "TWKilled",
    "PAWSActive",
    "PAWSEstab",
    "BeyondWindow",
    "TSEcrRejected",
    "PAWSOldAck",
    "PAWSTimewait",
    "ListenOverflows",
    "ListenDrops",
    "TCPMinTTLDrop",
    "TCPReqQFullDoCookies",
    "TCPReqQFullDrop",
    "TCPDeferAcceptDrop",
    "TCPZeroWindowDrop",
    "TCPFromZeroWindowAdv",
    "TCPToZeroWindowAdv",
    "TCPWantZeroWindowAdv",
    "TCPOFOQueue",
    "TCPOFOMerge",
    "TCPRcvCollapsed",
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
    "TCPAbortOnData",
    "TCPAbortOnClose",
    "TCPAbortOnLinger",
    "TCPTimeWaitOverflow",
    "TCPAbortOnTimeout",
    "TCPSACKReneging",
    "TCPSACKReorder",
    "TCPRenoReorder",
    "TCPTSReorder",
    "TCPFastRetrans",
    "TCPSlowStartRetrans",
    "DelayedACKs",
    "TCPAckCompressed",
    "DelayedACKLost",
    "TCPDSACKOldSent",
    "TCPDSACKOfoSent",
    "TCPDSACKRecv",
    "TCPDSACKOfoRecv",
    "TCPDSACKIgnoredDubious",
    "TCPDSACKRecvSegs",
    "TCPChallengeACK",
    "TCPSYNChallenge",
    "TCPACKSkippedSynRecv",
    "TCPACKSkippedPAWS",
    "TCPACKSkippedSeq",
    "TCPACKSkippedFinWait2",
    "TCPACKSkippedTimeWait",
    "TCPACKSkippedChallenge",
    "TCPSpuriousRtxHostQueues",
    "TCPAutoCorking",
    "TCPHystartTrainDetect",
    "TCPHystartTrainCwnd",
    "TCPHystartDelayDetect",
    "TCPHystartDelayCwnd",
    "TCPMTUPFail",
    "TCPMTUPSuccess",
    "TCPMigrateReqSuccess",
    "TCPMigrateReqFailure",
    "TCPRetransFail",
    "TCPSynRetrans",
    "TCPKeepAlive",
    "TCPWinProbe",
    "TcpTimeoutRehash",
    "TcpDuplicateDataRehash",
];

/// The initial namespace's counters, without a lock: a flood of SYNs counts
/// each.
static INIT_NET: [AtomicU64; COUNT] = [const { AtomicU64::new(0) }; COUNT];
/// Those of the other namespaces that have counted something.
static NETS: IrqSafeSpinLock<TcbMap<u64, Box<[u64; COUNT]>>> = IrqSafeSpinLock::new(TcbMap::new());

/// `__NET_ADD_STATS(sock_net(sk), counter, n)`. A timer may still run for a
/// connection that was removed, and its namespace with it: nothing is counted
/// then, or the namespace's counters would come back and stay.
pub(crate) fn count(t: &Tcb, counter: Mib, n: u32) {
    if !t.removed {
        add(t.net_ns_id, counter, n);
    }
}

/// [`count`] for a namespace that is still there.
pub(super) fn add(net_ns_id: u64, counter: Mib, n: u32) {
    let n = u64::from(n);
    if net_ns_id == 0 {
        INIT_NET[counter as usize].fetch_add(n, Ordering::Relaxed);
        return;
    }
    let mut nets = NETS.lock();
    let set = nets
        .entry(net_ns_id)
        .or_insert_with(|| Box::new([0; COUNT]));
    set[counter as usize] = set[counter as usize].wrapping_add(n);
}

/// One counter of namespace `net_ns_id`.
pub fn get(net_ns_id: u64, counter: Mib) -> u64 {
    if net_ns_id == 0 {
        return INIT_NET[counter as usize].load(Ordering::Relaxed);
    }
    NETS.lock()
        .get(&net_ns_id)
        .map_or(0, |set| set[counter as usize])
}

/// Every counter of namespace `net_ns_id` with its name.
pub fn snapshot(net_ns_id: u64) -> Vec<(&'static str, u64)> {
    if net_ns_id == 0 {
        let values = INIT_NET.iter().map(|value| value.load(Ordering::Relaxed));
        return NAMES.into_iter().zip(values).collect();
    }
    let nets = NETS.lock();
    let set = nets.get(&net_ns_id);
    NAMES
        .into_iter()
        .enumerate()
        .map(|(i, name)| (name, set.map_or(0, |set| set[i])))
        .collect()
}

/// The namespace is gone, and its counters with it.
pub(crate) fn remove_namespace(net_ns_id: u64) {
    NETS.lock().remove(&net_ns_id);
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
