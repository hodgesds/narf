// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! What IPv6 counts for each device and network namespace, and
//! `/proc/net/{snmp6,dev_snmp6/<dev>}` (net/ipv6/proc.c of v7.4).

use alloc::string::String;
use core::fmt::Write as _;
use core::sync::atomic::{AtomicU64, Ordering};

use narf_lib::tcb_arena::{TcbArc, TcbString, TcbVec};

use crate::per_net::PerNet;
use crate::tcb_map::TcbMap;

/// Counters by their names in the files, in the order that those have them.
macro_rules! counters {
    ($(#[$doc:meta])* $name:ident: $($item:ident),* $(,)?) => {
        $(#[$doc])*
        #[derive(Clone, Copy, Debug)]
        // Those that nothing counts here are 0 in the files.
        #[allow(dead_code)]
        pub(crate) enum $name { $($item),* }

        impl $name {
            const NAMES: &'static [&'static str] = &[$(stringify!($item)),*];
        }
    };
}

counters! {
    /// `snmp6_ipstats_list`, and `IPSTATS_MIB_REASM_OVERLAPS`, which link messages alone have.
    Ip6: InReceives, InHdrErrors, InTooBigErrors, InNoRoutes, InAddrErrors, InUnknownProtos,
    InTruncatedPkts, InDiscards, InDelivers, OutForwDatagrams, OutRequests, OutDiscards,
    OutNoRoutes, ReasmTimeout, ReasmReqds, ReasmOKs, ReasmFails, FragOKs, FragFails, FragCreates,
    InMcastPkts, OutMcastPkts, InOctets, OutOctets, InMcastOctets, OutMcastOctets, InBcastOctets,
    OutBcastOctets, InNoECTPkts, InECT1Pkts, InECT0Pkts, InCEPkts, OutTransmits, ReasmOverlaps,
}

counters! {
    /// `snmp6_icmp6_list`. The last one is counted for the namespace alone.
    Icmp6: InMsgs, InErrors, OutMsgs, OutErrors, InCsumErrors, OutRateLimitHost,
}

counters! {
    /// `snmp6_udp6_list`; the errors of memory are `sk_mem`'s. `Udp6InDatagrams` are those
    /// that programs have read ([`datagram_read`]).
    Udp6: InDatagrams, NoPorts, InErrors, OutDatagrams, RcvbufErrors, SndbufErrors, InCsumErrors,
    IgnoredMulti, MemErrors,
}

const IP6: usize = Ip6::NAMES.len();
const ICMP6: usize = Icmp6::NAMES.len();
const UDP6: usize = Udp6::NAMES.len();

/// `icmp6type2name`: every type that has a name of its own in the files, by number.
const ICMP6_TYPES: &[(usize, &str)] = &[
    (1, "DestUnreachs"),
    (2, "PktTooBigs"),
    (3, "TimeExcds"),
    (4, "ParmProblems"),
    (128, "Echos"),
    (129, "EchoReplies"),
    (130, "GroupMembQueries"),
    (131, "GroupMembResponses"),
    (132, "GroupMembReductions"),
    (133, "RouterSolicits"),
    (134, "RouterAdvertisements"),
    (135, "NeighborSolicits"),
    (136, "NeighborAdvertisements"),
    (137, "Redirects"),
    (143, "MLDv2Reports"),
];

/// `ipstats_mib`, `icmpv6_mib`, `icmpv6msg_mib` and `udp_mib` of a device or of all.
#[derive(Debug)]
struct Mib {
    ip: [AtomicU64; IP6],
    icmp: [AtomicU64; ICMP6],
    udp: [AtomicU64; UDP6],
    /// By the ICMPv6 type, those that were sent from 256 on.
    types: TcbVec<AtomicU64>,
}

/// How many counters of messages by their type a [`Mib`] has.
const TYPES: usize = 512;
/// What a [`Mib`] takes.
pub(super) const MIB_MEMORY: usize = size_of::<Mib>() + TYPES * size_of::<AtomicU64>();

impl Mib {
    #[inline(never)]
    fn new() -> TcbArc<Self> {
        TcbArc::new(Self {
            ip: [const { AtomicU64::new(0) }; IP6],
            icmp: [const { AtomicU64::new(0) }; ICMP6],
            udp: [const { AtomicU64::new(0) }; UDP6],
            types: (0..TYPES).map(|_| AtomicU64::new(0)).collect(),
        })
    }
}

/// Where the packets of a device are counted: for itself and for its namespace.
#[derive(Clone, Debug)]
pub(crate) struct Counters {
    device: TcbArc<Mib>,
    all: TcbArc<Mib>,
}

impl Counters {
    fn each(&self, count: impl Fn(&Mib)) {
        count(&self.device);
        count(&self.all);
    }

    pub(crate) fn ip(&self, what: Ip6, n: usize) {
        self.each(|mib| add(&mib.ip[what as usize], n));
    }

    pub(crate) fn icmp(&self, what: Icmp6) {
        self.each(|mib| add(&mib.icmp[what as usize], 1));
    }

    /// `ICMP6_MIB_RATELIMITHOST`: a destination has had enough messages.
    pub(crate) fn limited(&self) {
        add(&self.all.icmp[Icmp6::OutRateLimitHost as usize], 1);
    }

    pub(crate) fn udp(&self, what: Udp6) {
        self.each(|mib| add(&mib.udp[what as usize], 1));
    }

    /// An ICMPv6 message of type `kind` came in, or was sent.
    pub(crate) fn icmp_message(&self, kind: u8, sent: bool) {
        let at = usize::from(kind) + if sent { 256 } else { 0 };
        self.each(|mib| add(&mib.types[at], 1));
        if sent {
            self.icmp(Icmp6::OutMsgs);
        }
    }

    /// `ip6_rcv_core`: `packet` came in.
    pub(crate) fn received(&self, packet: &[u8]) {
        // The lower half of the traffic class begins in the second byte.
        let class = packet.get(1).map_or(0, |b| b >> 4);
        self.arrived((1, packet.len()), class, packet.get(24) == Some(&0xff));
    }

    /// `ip6_rcv_core`: `packets` of `len` bytes together came in with the traffic class
    /// `class`, to a group with `mcast`.
    fn arrived(&self, (packets, len): (usize, usize), class: u8, mcast: bool) {
        self.ip(Ip6::InReceives, packets);
        self.ip(Ip6::InOctets, len);
        let ecn = match class & 3 {
            1 => Ip6::InECT1Pkts,
            2 => Ip6::InECT0Pkts,
            3 => Ip6::InCEPkts,
            _ => Ip6::InNoECTPkts,
        };
        self.ip(ecn, packets);
        if mcast {
            self.ip(Ip6::InMcastPkts, packets);
            self.ip(Ip6::InMcastOctets, len);
        }
    }

    /// `ip6_finish_output2`: a packet of `len` bytes went out, to a group with `mcast`.
    /// `own` is whether it is one of this host's, whole (`ip6_xmit`).
    pub(crate) fn sent(&self, len: usize, mcast: bool, own: bool) {
        if own {
            self.ip(Ip6::OutRequests, 1);
        }
        self.ip(Ip6::OutTransmits, 1);
        self.ip(Ip6::OutOctets, len);
        if mcast {
            self.ip(Ip6::OutMcastPkts, 1);
            self.ip(Ip6::OutMcastOctets, len);
        }
    }

    /// `ip6_fragment`: a packet of this host leaves in `pieces`.
    pub(crate) fn fragmented(&self, pieces: usize) {
        self.ip(Ip6::OutRequests, 1);
        self.ip(Ip6::FragOKs, 1);
        self.ip(Ip6::FragCreates, pieces);
    }
}

fn add(counter: &AtomicU64, n: usize) {
    counter.fetch_add(n as u64, Ordering::Relaxed);
}

/// The counters of a network namespace.
#[derive(Debug, Default)]
struct NetMib {
    /// Those of all devices, also of ones that are gone.
    all: Option<TcbArc<Mib>>,
    /// By the kernel's own name of the device.
    devices: TcbMap<TcbString, TcbArc<Mib>>,
}

static MIBS: PerNet<NetMib> = PerNet::new(NetMib {
    all: None,
    devices: TcbMap::new(),
});

/// The counters of the device `name`.
pub(crate) fn of(net_ns_id: u64, name: &str) -> Counters {
    {
        let mibs = MIBS.of(net_ns_id);
        let mibs = mibs.lock();
        if let (Some(all), Some(device)) = (&mibs.all, mibs.devices.get(name)) {
            return Counters {
                device: device.clone(),
                all: all.clone(),
            };
        }
    }
    start(net_ns_id, name)
}

/// [`of`] for a device that nothing was counted for yet. What a packet counts that is
/// still on its way when its device is gone from the registry, or its namespace, is not
/// kept.
#[inline(never)]
fn start(net_ns_id: u64, name: &str) -> Counters {
    let (device, all) = (Mib::new(), Mib::new());
    if !super::conf::is_registered(net_ns_id, name) {
        let known = MIBS.of(net_ns_id).lock().all.clone();
        return Counters {
            device,
            all: known.unwrap_or(all),
        };
    }
    let counters = {
        let mibs = MIBS.of_mut(net_ns_id);
        let mut mibs = mibs.lock();
        let all = mibs.all.get_or_insert(all).clone();
        let device = mibs.devices.entry(TcbString::from(name)).or_insert(device);
        Counters {
            device: device.clone(),
            all,
        }
    };
    // As in [`super::conf`].
    if !super::conf::is_registered(net_ns_id, name) {
        remove_device(net_ns_id, name);
    }
    counters
}

/// Count `what` of the datagrams of a namespace, whatever device they are of.
fn count_udp(net_ns_id: u64, what: Udp6) {
    let mibs = MIBS.of_mut(net_ns_id);
    let mut mibs = mibs.lock();
    let all = mibs.all.get_or_insert_with(Mib::new);
    add(&all.udp[what as usize], 1);
}

/// `udpv6_recvmsg`: a program in namespace `net_ns_id` has read a datagram.
pub fn datagram_read(net_ns_id: u64) {
    count_udp(net_ns_id, Udp6::InDatagrams);
}

/// `udpv6_queue_rcv_one_skb`: a socket has refused a datagram.
pub(crate) fn datagram_refused(net_ns_id: u64) {
    count_udp(net_ns_id, Udp6::InErrors);
}

/// `csum_copy_err` of `udpv6_recvmsg`, and `csum_error`: the checksum of a datagram that has
/// waited for its reader is wrong.
pub(crate) fn checksum_is_wrong(net_ns_id: u64) {
    count_udp(net_ns_id, Udp6::InCsumErrors);
    count_udp(net_ns_id, Udp6::InErrors);
}

/// `udp_v6_send_skb`: a socket has sent a datagram to this host.
pub fn datagram_looped(net_ns_id: u64) {
    count_udp(net_ns_id, Udp6::OutDatagrams);
}

/// `__udp6_lib_rcv`: nobody here has the port of a datagram of this host.
pub fn datagram_unclaimed(net_ns_id: u64) {
    count_udp(net_ns_id, Udp6::NoPorts);
}

/// `ip6_dst_lookup_tail`: there is no route for what a socket would send.
pub fn no_route(net_ns_id: u64) {
    let mibs = MIBS.of_mut(net_ns_id);
    let mut mibs = mibs.lock();
    let all = mibs.all.get_or_insert_with(Mib::new);
    add(&all.ip[Ip6::OutNoRoutes as usize], 1);
}

/// `ip6_xmit`, `ip6_finish_output2`, `ip6_rcv_core`, `ip6_protocol_deliver_rcu`: this host
/// sends `packets` of `len` bytes together to its own address `to`, which the socket layer
/// hands over without a frame on `lo`. `passed` is `None` if they did not get out, else
/// whether they got in. They arrive on `lo`; the rest counts for the device that has the
/// address (`rt6i_idev`).
pub(crate) fn within_host(
    net_ns_id: u64,
    to: &[u8; 16],
    (packets, len): (usize, usize),
    class: u8,
    passed: Option<bool>,
) {
    let own = (*to != super::addrs::LOOPBACK)
        .then(|| super::addrs::find_in(net_ns_id, to, None))
        .flatten();
    let device = of(
        net_ns_id,
        own.as_ref().map_or("lo", |ifa| ifa.addr.iface.as_str()),
    );
    device.ip(Ip6::OutRequests, packets);
    let Some(received) = passed else {
        // `ip6_send_skb`.
        device.ip(Ip6::OutDiscards, packets);
        return;
    };
    device.ip(Ip6::OutTransmits, packets);
    device.ip(Ip6::OutOctets, len);
    of(net_ns_id, "lo").arrived((packets, len), class, false);
    if received {
        device.ip(Ip6::InDelivers, packets);
    }
}

/// `ip6_dev_loopback_xmit`: a copy of `len` bytes of a packet to a group comes back to this
/// host on the device `name`, and is `received` by it.
pub(crate) fn group_copy(net_ns_id: u64, name: &str, len: usize, class: u8, received: bool) {
    let device = of(net_ns_id, name);
    device.arrived((1, len), class, true);
    if received {
        device.ip(Ip6::InDelivers, 1);
    }
}

/// [`within_host`] for `len` bytes of a TCP stream: in segments as large as `lo` takes
/// them, with the option of time stamps and `extension` bytes of extension headers.
pub fn stream_within_host(net_ns_id: u64, to: &[u8; 16], class: u8, len: usize, extension: usize) {
    let headers = 40 + 32 + extension;
    let mtu = || crate::iface::lookup_in(net_ns_id, "lo").map_or(65_536, |lo| lo.mtu as usize);
    // Every MTU that IPv6 has has room for a short one.
    let segments = if len + headers <= 1280 {
        1
    } else {
        len.div_ceil(mtu().min(65_536).saturating_sub(headers).max(1))
    };
    let octets = len + segments * headers;
    within_host(net_ns_id, to, (segments, octets), class, Some(true));
}

/// `snmp6_unregister_dev`.
pub(super) fn remove_device(net_ns_id: u64, name: &str) {
    MIBS.of(net_ns_id).lock().devices.remove(name);
}

pub(super) fn remove_namespace(net_ns_id: u64) {
    MIBS.remove(net_ns_id);
}

/// `snmp6_fill_stats`: `IFLA_INET6_STATS` and `IFLA_INET6_ICMP6STATS`, each with its
/// length first.
pub(crate) fn link_stats(net_ns_id: u64, name: &str) -> ([u64; 38], [u64; 7]) {
    /// `IPSTATS_MIB_*` from 1 on. There are no packets to all, and no checksum.
    const ORDER: [Option<Ip6>; 37] = [
        Some(Ip6::InReceives),
        Some(Ip6::InOctets),
        Some(Ip6::InDelivers),
        Some(Ip6::InNoECTPkts),
        Some(Ip6::InECT1Pkts),
        Some(Ip6::InECT0Pkts),
        Some(Ip6::InCEPkts),
        Some(Ip6::OutRequests),
        Some(Ip6::OutTransmits),
        Some(Ip6::OutOctets),
        Some(Ip6::OutForwDatagrams),
        Some(Ip6::InHdrErrors),
        Some(Ip6::InTooBigErrors),
        Some(Ip6::InNoRoutes),
        Some(Ip6::InAddrErrors),
        Some(Ip6::InUnknownProtos),
        Some(Ip6::InTruncatedPkts),
        Some(Ip6::InDiscards),
        Some(Ip6::OutDiscards),
        Some(Ip6::OutNoRoutes),
        Some(Ip6::ReasmTimeout),
        Some(Ip6::ReasmReqds),
        Some(Ip6::ReasmOKs),
        Some(Ip6::ReasmFails),
        Some(Ip6::FragOKs),
        Some(Ip6::FragFails),
        Some(Ip6::FragCreates),
        Some(Ip6::InMcastPkts),
        Some(Ip6::OutMcastPkts),
        None,
        None,
        Some(Ip6::InMcastOctets),
        Some(Ip6::OutMcastOctets),
        Some(Ip6::InBcastOctets),
        Some(Ip6::OutBcastOctets),
        None,
        Some(Ip6::ReasmOverlaps),
    ];
    let mut ip = [0; 38];
    let mut icmp = [0; 7];
    ip[0] = 38;
    icmp[0] = 7;
    let mib = MIBS.of(net_ns_id).lock().devices.get(name).cloned();
    if let Some(mib) = mib {
        for (to, what) in ip[1..].iter_mut().zip(ORDER) {
            *to = what.map_or(0, |what| mib.ip[what as usize].load(Ordering::Relaxed));
        }
        // Their names are in the order of `ICMP6_MIB_*`.
        for (to, from) in icmp[1..].iter_mut().zip(&mib.icmp) {
            *to = from.load(Ordering::Relaxed);
        }
    }
    (ip, icmp)
}

/// `snmp6_seq_show`, or `snmp6_dev_seq_show` for the device that the kernel calls so.
pub fn render(net_ns_id: u64, device: Option<&str>) -> String {
    let mut out = String::new();
    let mib = {
        let mibs = MIBS.of(net_ns_id);
        let mibs = mibs.lock();
        match device {
            Some(name) => mibs.devices.get(name).cloned(),
            None => mibs.all.clone(),
        }
    };
    let mib = mib.unwrap_or_else(Mib::new);
    if let Some(name) = device {
        let dev = crate::iface::lookup_in(net_ns_id, name);
        line(
            &mut out,
            "",
            "ifIndex",
            dev.map_or(0, |dev| dev.ifindex.into()),
        );
    }
    let load = |counter: &AtomicU64| counter.load(Ordering::Relaxed);
    let shown = Ip6::ReasmOverlaps as usize;
    for (name, counter) in Ip6::NAMES.iter().zip(&mib.ip).take(shown) {
        line(&mut out, "Ip6", name, load(counter));
    }
    let shown = ICMP6 - usize::from(device.is_some());
    for (name, counter) in Icmp6::NAMES.iter().zip(&mib.icmp).take(shown) {
        line(&mut out, "Icmp6", name, load(counter));
    }
    // `snmp6_seq_show_icmpv6msg`: by name, and what there was by number.
    for (prefix, first) in [("Icmp6In", 0), ("Icmp6Out", 256)] {
        for (kind, name) in ICMP6_TYPES {
            line(&mut out, prefix, name, load(&mib.types[first + kind]));
        }
    }
    for (prefix, first) in [("Icmp6InType", 0), ("Icmp6OutType", 256)] {
        for kind in 0..256 {
            let n = load(&mib.types[first + kind]);
            if n != 0 {
                line(&mut out, prefix, &alloc::format!("{kind}"), n);
            }
        }
    }
    if device.is_none() {
        let memory = crate::sk_mem::mib_in(net_ns_id).udp6;
        let memory = [
            (Udp6::InErrors, memory.rcvbuf + memory.mem),
            (Udp6::RcvbufErrors, memory.rcvbuf),
            (Udp6::MemErrors, memory.mem),
        ];
        for (at, (name, counter)) in Udp6::NAMES.iter().zip(&mib.udp).enumerate() {
            let more = memory.iter().find(|(what, _)| *what as usize == at);
            let more = more.map_or(0, |(_, n)| *n);
            line(&mut out, "Udp6", name, load(counter) + more);
        }
    }
    out
}

/// `"%-32s\t%lu\n"`.
fn line(out: &mut String, prefix: &str, name: &str, n: u64) {
    let _ = writeln!(
        out,
        "{prefix}{name:<width$}\t{n}",
        width = 32 - prefix.len()
    );
}
