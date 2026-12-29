// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! What each network namespace counts of its ICMPv4 messages (`icmp_mib`, `icmpmsg_mib`, the
//! lines `Icmp` and `IcmpMsg` of `/proc/net/snmp` of Linux v7.4). Those that a limit held back
//! are [`crate::icmp_limit`]'s.

use alloc::vec::Vec;

use crate::per_net::PerNet;
use crate::tcb_map::TcbMap;

/// `ICMP_MIB_*`.
#[derive(Clone, Copy, Debug)]
#[repr(u8)]
pub(crate) enum Count {
    InMsgs,
    InErrors,
    InCsumErrors,
    OutMsgs,
    OutErrors,
}

const COUNTS: usize = Count::OutErrors as usize + 1;
/// Where the types of the messages that were sent begin.
const SENT: u16 = 0x100;

#[derive(Debug, Default)]
struct Mib {
    counts: [u64; COUNTS],
    /// By the type of the message, 512 at most.
    types: TcbMap<u16, u64>,
}

static MIBS: PerNet<Mib> = PerNet::new(Mib {
    counts: [0; COUNTS],
    types: TcbMap::new(),
});

/// The counters of a namespace.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Snapshot {
    pub in_msgs: u64,
    pub in_errors: u64,
    pub in_csum_errors: u64,
    pub out_msgs: u64,
    pub out_errors: u64,
    /// `icmpmsg_mib`: how many messages of a type came in, and from 256 on were sent, for
    /// those types that there were any of, in order.
    pub types: Vec<(u16, u64)>,
}

/// `__ICMP_INC_STATS`.
pub(crate) fn count(net_ns_id: u64, what: Count) {
    MIBS.of_mut(net_ns_id).lock().counts[what as usize] += 1;
}

/// `ICMPMSGIN_INC_STATS`: a message of the type `kind` came in.
pub(crate) fn received(net_ns_id: u64, kind: u8) {
    let mibs = MIBS.of_mut(net_ns_id);
    let mut mib = mibs.lock();
    *mib.types.entry(u16::from(kind)).or_default() += 1;
}

/// `icmp_out_count`: a message of the type `kind` is sent.
pub(crate) fn sent(net_ns_id: u64, kind: u8) {
    let mibs = MIBS.of_mut(net_ns_id);
    let mut mib = mibs.lock();
    mib.counts[Count::OutMsgs as usize] += 1;
    *mib.types.entry(SENT | u16::from(kind)).or_default() += 1;
}

/// What namespace `net_ns_id` has counted.
pub fn snapshot_in(net_ns_id: u64) -> Snapshot {
    let mibs = MIBS.of(net_ns_id);
    let mib = mibs.lock();
    let of = |what: Count| mib.counts[what as usize];
    Snapshot {
        in_msgs: of(Count::InMsgs),
        in_errors: of(Count::InErrors),
        in_csum_errors: of(Count::InCsumErrors),
        out_msgs: of(Count::OutMsgs),
        out_errors: of(Count::OutErrors),
        types: mib.types.iter().map(|(kind, n)| (*kind, *n)).collect(),
    }
}

/// Namespace `net_ns_id` ended.
pub(crate) fn remove_namespace(net_ns_id: u64) {
    MIBS.remove(net_ns_id);
}
