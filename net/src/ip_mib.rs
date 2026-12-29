// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Related Linux source: net/ipv4/proc.c (snmp4_ipstats_list, snmp4_ipextstats_list),
// net/ipv4/ip_input.c, net/ipv4/ip_output.c of v7.4.
// Linux kernel credits: see LICENSES.md.

//! What each network namespace counts of its IPv4 packets (`net->mib.ip_statistics`): the
//! lines `Ip` of `/proc/net/snmp` and `IpExt` of `/proc/net/netstat`. Reassembly is counted by
//! [`crate::ip_fragment`], the making of fragments by [`crate::ip_output`] and the protocols
//! that nobody has by [`crate::ip_unknown`].

use core::sync::atomic::{AtomicU64, Ordering};

use narf_lib::tcb_arena::TcbArc;

use crate::per_net::PerNet;

/// `IPSTATS_MIB_*`, by the names in the files.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Ip {
    InReceives,
    InHdrErrors,
    InAddrErrors,
    ForwDatagrams,
    InDiscards,
    InDelivers,
    OutRequests,
    OutDiscards,
    OutNoRoutes,
    OutTransmits,
    InNoRoutes,
    InTruncatedPkts,
    InMcastPkts,
    OutMcastPkts,
    InBcastPkts,
    OutBcastPkts,
    InOctets,
    OutOctets,
    InMcastOctets,
    OutMcastOctets,
    InBcastOctets,
    OutBcastOctets,
    InCsumErrors,
    InNoEctPkts,
    InEct1Pkts,
    InEct0Pkts,
    InCePkts,
}

const COUNT: usize = Ip::InCePkts as usize + 1;

/// The counters of a namespace.
#[derive(Debug)]
struct Mib([AtomicU64; COUNT]);

impl Mib {
    const fn new() -> Self {
        Self([const { AtomicU64::new(0) }; COUNT])
    }

    fn add(&self, what: Ip, n: u64) {
        self.0[what as usize].fetch_add(n, Ordering::Relaxed);
    }
}

static INITIAL: Mib = Mib::new();
/// Those of the other namespaces, from their first packet on.
static OTHERS: PerNet<Option<TcbArc<Mib>>> = PerNet::new(None);

/// Count with the counters of namespace `net_ns_id`.
fn with(net_ns_id: u64, count: impl FnOnce(&Mib)) {
    if net_ns_id == 0 {
        count(&INITIAL);
        return;
    }
    let mib = OTHERS
        .of_mut(net_ns_id)
        .lock()
        .get_or_insert_with(|| TcbArc::new(Mib::new()))
        .clone();
    count(&mib);
}

/// `IP_ADD_STATS`.
pub(crate) fn add(net_ns_id: u64, what: Ip, n: usize) {
    with(net_ns_id, |mib| mib.add(what, n as u64));
}

/// `IP_INC_STATS`.
pub fn count(net_ns_id: u64, what: Ip) {
    add(net_ns_id, what, 1);
}

/// `ip_send_skb`, `raw_send_hdrinc`: a packet that this host sends and that does not get out
/// counts.
pub(crate) fn sent_or_discarded<T, E>(net_ns_id: u64, sent: Result<T, E>) -> Result<T, E> {
    sent.inspect_err(|_| count(net_ns_id, Ip::OutDiscards))
}

/// What namespace `net_ns_id` has counted.
pub fn get(net_ns_id: u64, what: Ip) -> u64 {
    if net_ns_id == 0 {
        return INITIAL.0[what as usize].load(Ordering::Relaxed);
    }
    let table = OTHERS.of(net_ns_id);
    let mib = table.lock();
    mib.as_ref()
        .map_or(0, |mib| mib.0[what as usize].load(Ordering::Relaxed))
}

/// `snmp4_ipextstats_list`: the counters of the line `IpExt` in their order, but for the last
/// one, which is [`crate::ip_fragment`]'s.
const EXTENDED: [Ip; 17] = [
    Ip::InNoRoutes,
    Ip::InTruncatedPkts,
    Ip::InMcastPkts,
    Ip::OutMcastPkts,
    Ip::InBcastPkts,
    Ip::OutBcastPkts,
    Ip::InOctets,
    Ip::OutOctets,
    Ip::InMcastOctets,
    Ip::OutMcastOctets,
    Ip::InBcastOctets,
    Ip::OutBcastOctets,
    Ip::InCsumErrors,
    Ip::InNoEctPkts,
    Ip::InEct1Pkts,
    Ip::InEct0Pkts,
    Ip::InCePkts,
];

/// The values of the line `IpExt` of `/proc/net/netstat` for namespace `net_ns_id`.
pub fn extended(net_ns_id: u64) -> [u64; 18] {
    let mut values = [0; 18];
    for (value, what) in values.iter_mut().zip(EXTENDED) {
        *value = get(net_ns_id, what);
    }
    values[17] = crate::ip_fragment::stats_in(net_ns_id).overlaps;
    values
}

/// `ip_rcv_core`: `packet` came in, whose link layer may have made it longer. Whether it goes
/// on: its header is right, and it is all there.
#[must_use]
pub(crate) fn received(net_ns_id: u64, packet: &[u8]) -> bool {
    let mut goes_on = false;
    with(net_ns_id, |mib| {
        mib.add(Ip::InReceives, 1);
        mib.add(Ip::InOctets, packet.len() as u64);
        goes_on = match look_at(mib, packet) {
            Ok(()) => true,
            Err(Ip::InCsumErrors) => {
                mib.add(Ip::InCsumErrors, 1);
                mib.add(Ip::InHdrErrors, 1);
                false
            }
            Err(why) => {
                mib.add(why, 1);
                false
            }
        };
    });
    goes_on
}

/// The counter for a packet with the type of service `tos`.
fn ecn(tos: u8) -> Ip {
    match tos & 3 {
        1 => Ip::InEct1Pkts,
        2 => Ip::InEct0Pkts,
        3 => Ip::InCePkts,
        _ => Ip::InNoEctPkts,
    }
}

fn look_at(mib: &Mib, packet: &[u8]) -> Result<(), Ip> {
    let Some(header) = packet.first_chunk::<20>() else {
        return Err(Ip::InHdrErrors);
    };
    let len = usize::from(header[0] & 0xf) * 4;
    if len < header.len() || header[0] >> 4 != 4 {
        return Err(Ip::InHdrErrors);
    }
    mib.add(ecn(header[1]), 1);
    let whole = packet.get(..len).ok_or(Ip::InHdrErrors)?;
    if crate::pkt::ip_checksum(whole) != 0 {
        return Err(Ip::InCsumErrors);
    }
    // `iph_totlen`: a packet that was put together of others can be too long for the field.
    let total = match usize::from(u16::from_be_bytes([header[2], header[3]])) {
        0 if packet.len() > usize::from(u16::MAX) => packet.len(),
        total => total,
    };
    if packet.len() < total {
        return Err(Ip::InTruncatedPkts);
    }
    if total < len {
        return Err(Ip::InHdrErrors);
    }
    Ok(())
}

/// The kinds of packets to many that are counted for themselves (`rt->rt_type`).
fn to_many(net_ns_id: u64, dst: [u8; 4]) -> Option<bool> {
    if crate::ip_local::is_multicast(dst) {
        Some(true)
    } else {
        crate::iface::is_broadcast_in(net_ns_id, dst).then_some(false)
    }
}

/// `ip_rcv_finish_core`: a packet of `len` bytes to `dst` has a way in.
pub(crate) fn has_a_way_in(net_ns_id: u64, dst: [u8; 4], len: usize) {
    let (packets, octets) = match to_many(net_ns_id, dst) {
        Some(true) => (Ip::InMcastPkts, Ip::InMcastOctets),
        Some(false) => (Ip::InBcastPkts, Ip::InBcastOctets),
        None => return,
    };
    with(net_ns_id, |mib| {
        mib.add(packets, 1);
        mib.add(octets, len as u64);
    });
}

/// `ip_finish_output2`: `packet` leaves, whether or not its neighbour is known.
pub(crate) fn sent(net_ns_id: u64, packet: &[u8]) {
    let Some(header) = packet.first_chunk::<20>() else {
        return;
    };
    let len = match usize::from(u16::from_be_bytes([header[2], header[3]])) {
        0 => packet.len(),
        len => len.min(packet.len()),
    };
    let dst = [header[16], header[17], header[18], header[19]];
    leaves(net_ns_id, dst, (1, len));
}

/// `ip_do_fragment`: a packet to `dst` that [`sent`] has counted leaves in `pieces`, whose
/// headers have `header` bytes.
pub(crate) fn sent_in_pieces(net_ns_id: u64, dst: [u8; 4], pieces: usize, header: usize) {
    let more = pieces.saturating_sub(1);
    leaves(net_ns_id, dst, (more, more * header));
}

fn leaves(net_ns_id: u64, dst: [u8; 4], (packets, octets): (usize, usize)) {
    let many = match to_many(net_ns_id, dst) {
        Some(true) => Some((Ip::OutMcastPkts, Ip::OutMcastOctets)),
        Some(false) => Some((Ip::OutBcastPkts, Ip::OutBcastOctets)),
        None => None,
    };
    with(net_ns_id, |mib| {
        if let Some((in_packets, in_octets)) = many {
            mib.add(in_packets, packets as u64);
            mib.add(in_octets, octets as u64);
        }
        mib.add(Ip::OutTransmits, packets as u64);
        mib.add(Ip::OutOctets, octets as u64);
    });
}

/// There is no way for what a socket would send, by the rule or the route that says `errno`.
pub fn no_route(net_ns_id: u64, errno: i32) {
    if i64::from(errno) == narf_lib::errno::ENETUNREACH {
        count(net_ns_id, Ip::OutNoRoutes);
    }
}

/// This host sends `packets` of `len` bytes together to its own address `to`, which the socket
/// layer hands over without a frame on `lo`. `passed` is `None` if they did not get out, else
/// whether they got in.
pub(crate) fn within_host(
    net_ns_id: u64,
    to: [u8; 4],
    (packets, len): (usize, usize),
    tos: u8,
    passed: Option<bool>,
) {
    add(net_ns_id, Ip::OutRequests, packets);
    let Some(received) = passed else {
        return;
    };
    leaves(net_ns_id, to, (packets, len));
    arrives(net_ns_id, to, (packets, len), tos, received);
}

/// `ip_mc_output`, `dev_loopback_xmit`: a copy of `len` bytes of a packet to many comes back to
/// this host, and is `received` by it.
pub(crate) fn copy_of_own(net_ns_id: u64, to: [u8; 4], len: usize, tos: u8, received: bool) {
    arrives(net_ns_id, to, (1, len), tos, received);
}

fn arrives(net_ns_id: u64, to: [u8; 4], (packets, len): (usize, usize), tos: u8, received: bool) {
    with(net_ns_id, |mib| {
        mib.add(Ip::InReceives, packets as u64);
        mib.add(Ip::InOctets, len as u64);
        mib.add(ecn(tos), packets as u64);
        if received {
            mib.add(Ip::InDelivers, packets as u64);
        }
    });
    has_a_way_in(net_ns_id, to, len);
}

/// [`within_host`] for `len` bytes of a TCP stream: in segments as large as `lo` takes them,
/// with the option of time stamps.
pub fn stream_within_host(net_ns_id: u64, to: [u8; 4], tos: u8, len: usize) {
    const HEADERS: usize = 20 + 32;
    let mtu = crate::iface::lookup_in(net_ns_id, "lo").map_or(65_536, |lo| lo.mtu as usize);
    let room = mtu.min(65_536).saturating_sub(HEADERS).max(1);
    let segments = len.div_ceil(room).max(1);
    let octets = len + segments * HEADERS;
    within_host(net_ns_id, to, (segments, octets), tos, Some(true));
}

/// Namespace `net_ns_id` ended.
pub(crate) fn remove_namespace(net_ns_id: u64) {
    OTHERS.remove(net_ns_id);
}
