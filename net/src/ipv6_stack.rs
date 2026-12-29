// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Top-level IPv6 RX/TX dispatch — sibling to the IPv4 path in
//! `tcp_stack`.
//!
//! References (public-only):
//! - RFC 8200 — Internet Protocol, Version 6 (IPv6) Specification. §3
//!   (header), §4 (extension headers), §8 (upper-layer checksums via
//!   the pseudo-header).
//!   <https://datatracker.ietf.org/doc/html/rfc8200>
//! - RFC 4861 — Neighbor Discovery for IP version 6. §4.6 (option
//!   formats).
//!   <https://datatracker.ietf.org/doc/html/rfc4861>
//! - RFC 8504 — IPv6 Node Requirements. §4 (extension-header handling).
//!   <https://datatracker.ietf.org/doc/html/rfc8504>
//!
//! Owns:
//! - Walking the next-header chain to land on the L4 header.
//! - Dispatching ICMPv6 → NDP / Echo / raw socket.
//! - Surfacing a small fragment reassembly buffer (RFC 8200 §4.5).
//! - Building outbound IPv6 + ICMPv6 frames + computing the pseudo
//!   checksum.
//! - Originating ICMPv6 messages on an interface (Echo Request/Reply,
//!   solicited + unsolicited Neighbor Advertisement, RFC 4443 error
//!   messages) — the transmit surface; see [`send_icmp6_in`].

extern crate alloc;

use crate::tcb_map::TcbMap;
use alloc::boxed::Box;
use alloc::string::String;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use narf_lib::tcb_map::TcbChunks;

use narf_lib::sync::IrqSafeSpinLock;
use narf_lib::sysctl::ipv6::{device_in, Key};

use crate::arp_cache::{NeighCont, PendingTable};
use crate::ipv6::mib::{self, Icmp6, Ip6, Udp6};
use crate::ipv6::{flowlabel, icmp6_sock, ndp, slaac};
use crate::netfilter::HOOKS_IN;
use crate::pkt::{ip_checksum, write_eth_header, ETHERTYPE_IPV6, ETH_HDR_LEN};
use crate::pkt_ipv6::{
    pseudo_checksum, Icmpv6Header, Ipv6Header, ICMPV6_DESTINATION_UNREACHABLE, ICMPV6_ECHO_REPLY,
    ICMPV6_ECHO_REQUEST, ICMPV6_HDR_LEN, ICMPV6_NEIGHBOR_ADVERTISEMENT,
    ICMPV6_NEIGHBOR_SOLICITATION, ICMPV6_PACKET_TOO_BIG, ICMPV6_PARAMETER_PROBLEM, ICMPV6_REDIRECT,
    ICMPV6_ROUTER_ADVERTISEMENT, ICMPV6_ROUTER_SOLICITATION, ICMPV6_TIME_EXCEEDED, IPV6_HDR_LEN,
    NEXT_HEADER_DESTINATION_OPTIONS, NEXT_HEADER_FRAGMENT, NEXT_HEADER_HBH, NEXT_HEADER_ICMPV6,
    NEXT_HEADER_ROUTING, NEXT_HEADER_TCP, NEXT_HEADER_UDP,
};
use crate::xfrm::input::{current_sas, SecPathSas};

use crate::icmp_err::ErrorRx;
use crate::ipv6::tx_headers::{flowinfo, TxHeaders};
use crate::rx_headers::RxHeadersScope;

/// `NEXTHDR_NONE`: nothing follows.
const NEXTHDR_NONE: u8 = 59;
const IPPROTO_ESP: u8 = 50;
const IPPROTO_AH: u8 = 51;
const IPPROTO_COMP: u8 = 108;

/// Result of walking the next-header chain.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct L4 {
    /// Final L4 protocol number (TCP=6, UDP=17, ICMPv6=58).
    pub proto: u8,
    /// Offset of the L4 header within the original payload.
    pub offset: usize,
    /// The chain has a Fragment header.
    pub fragmented: bool,
}

/// Walk the next-header chain. Returns `Some` with the final L4 proto, known
/// or not (a raw socket may be for it), and offset of the L4 header into the
/// original `payload`. Returns `None` on malformed extensions.
pub fn skip_extension_headers(initial_nh: u8, payload: &[u8]) -> Option<L4> {
    let mut nh = initial_nh;
    let mut off = 0usize;
    let mut fragmented = false;
    loop {
        match nh {
            NEXT_HEADER_HBH | NEXT_HEADER_DESTINATION_OPTIONS | NEXT_HEADER_ROUTING => {
                if off + 2 > payload.len() {
                    return None;
                }
                // Format (RFC 8200 §4.3): Next Header (1) + Hdr Ext Len
                // (1, in 8-octet units, not counting the first 8 octets).
                let next = payload[off];
                let ext_len = payload[off + 1] as usize;
                let total = (ext_len + 1) * 8;
                if off + total > payload.len() {
                    return None;
                }
                nh = next;
                off += total;
            }
            NEXT_HEADER_FRAGMENT => {
                if off + 8 > payload.len() {
                    return None;
                }
                // Fragment header is fixed 8 bytes (RFC 8200 §4.5).
                let next = payload[off];
                nh = next;
                off += 8;
                fragmented = true;
            }
            // ESP (50) and AH (51) end the chain too, for the xfrm hook.
            _ => {
                return Some(L4 {
                    proto: nh,
                    offset: off,
                    fragmented,
                });
            }
        }
    }
}

/// Fragment reassembly key (`struct frag_v6_compare_key`), within one network
/// namespace.
#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct FragKey {
    src: [u8; 16],
    dst: [u8; 16],
    id: u32,
    /// The arrival interface when the destination means something else on
    /// another one (link-local, multicast), else 0 (`fq_find`).
    iif: u32,
}

#[derive(Debug)]
struct FragBuf {
    /// The fragments, joined where they touch, by offset.
    runs: crate::ip_fragment::Runs,
    /// The IPsec SAs that every fragment here came through.
    sec_path: SecPathSas,
    /// The datagram's length as far as it is known (`q.len`).
    len: usize,
    /// Bytes queued (`q.meat`).
    meat: usize,
    /// Final next-header value (carried in the first fragment).
    nh: u8,
    /// Monotonic time the first-arriving fragment was received.
    first_ns: u64,
    /// When the timer abandons the reassembly.
    deadline_ns: u64,
    /// Whether the offset-0 (first) fragment arrived (Linux
    /// `INET_FRAG_FIRST_IN`). Only reassemblies with this set get a
    /// Time Exceeded on timeout.
    first_in: bool,
    /// Whether the last fragment arrived (`INET_FRAG_LAST_IN`): `len` is
    /// final.
    last_in: bool,
    /// The interface the latest fragment arrived on (`fq->iif`), which an
    /// error leaves by.
    iface: String,
    /// The offset-0 fragment's full IPv6 packet as received (header +
    /// Fragment header + payload), capped at the minimum IPv6 MTU:
    /// the §2.4(c) quote bound (1232 bytes) never needs more. This is
    /// the invoking packet quoted by the Time Exceeded error when
    /// this reassembly times out.
    invoking: Vec<u8>,
    /// A queued fragment was not `CHECKSUM_UNNECESSARY`, so the
    /// reassembled datagram is `CHECKSUM_NONE` (`inet_frag_reasm_finish`).
    csum_none: bool,
    /// This reassembly's share of [`Frags6::mem`].
    mem: usize,
    /// Its key in [`Frags6::by_age`].
    age: u64,
    /// What it says beside the datagram.
    of_first: Unfragmented,
}

/// What a completed reassembly says beside the datagram.
#[derive(Debug, Default)]
pub(crate) struct Unfragmented {
    /// The headers ahead of the Fragment header of the first fragment, and the
    /// protocol of the first of them.
    before: Vec<u8>,
    protocol: u8,
    /// `q.max_size`: the length of the longest fragment, a whole packet.
    max_size: u32,
}

/// One network namespace's reassemblies (`net->ipv6.fqdir`).
#[derive(Debug, Default)]
struct Frags6 {
    queues: TcbMap<FragKey, FragBuf>,
    /// The reassemblies in the order they started, which is the order they
    /// time out in.
    by_age: TcbMap<u64, FragKey>,
    next_age: u64,
    /// Memory in use (`fqdir->mem`).
    mem: usize,
}

impl Frags6 {
    fn remove(&mut self, key: &FragKey) -> Option<FragBuf> {
        let buf = self.queues.remove(key)?;
        self.by_age.remove(&buf.age);
        self.mem = self.mem.saturating_sub(buf.mem);
        Some(buf)
    }

    /// `ip6_frag_expire`: abandon the reassemblies `due` picks, oldest first
    /// up to one that is not, and add to `expired` those whose first
    /// (offset-0) fragment arrived. Linux sends no error for the others.
    fn expire(
        &mut self,
        net_ns_id: u64,
        due: impl Fn(&FragBuf) -> bool,
        expired: &mut TcbChunks<ExpiredReassembly>,
    ) {
        while let Some(key) = self.by_age.values().next().copied() {
            if !self.queues.get(&key).is_some_and(&due) {
                return;
            }
            let Some(buf) = self.remove(&key) else {
                return;
            };
            if buf.first_in && !buf.invoking.is_empty() {
                expired.push(ExpiredReassembly {
                    net_ns_id,
                    iface: buf.iface,
                    src: key.src,
                    dst: key.dst,
                    invoking: buf.invoking,
                });
            }
        }
    }
}

/// A reassembly abandoned by the 60 s timeout whose sender is owed a
/// Time Exceeded (code 1) error (RFC 4443 §3.3, Linux
/// `ip6_expire_frag_queue`). Only reassemblies whose first (offset-0)
/// fragment arrived are reported — Linux sends no error if the first
/// segment did not arrive.
#[derive(Debug)]
pub struct ExpiredReassembly {
    /// The network namespace and interface its fragments arrived on.
    pub net_ns_id: u64,
    pub iface: String,
    /// Source of the timed-out datagram (the error's destination).
    pub src: [u8; 16],
    /// Destination of the timed-out datagram (the error's source).
    pub dst: [u8; 16],
    /// The first fragment's full IPv6 packet, quoted by the error.
    pub invoking: Vec<u8>,
}

/// Each network namespace's reassemblies.
static FRAGS: IrqSafeSpinLock<TcbMap<u64, Frags6>> = IrqSafeSpinLock::new(TcbMap::new());

/// `net->ipv6.fqdir->high_thresh` (IPV6_FRAG_HIGH_THRESH): a namespace whose
/// reassemblies use more memory than this takes no further fragment until
/// some of them complete or time out.
pub const IPV6_FRAG_HIGH_THRESH: usize = 4 * 1024 * 1024;

/// A learned path MTU (`rt6_do_update_pmtu`).
#[derive(Copy, Clone, Debug)]
struct PathMtu {
    mtu: u32,
    expires_ns: u64,
}

/// Path MTUs below the interface's, by namespace and destination.
static PMTU: IrqSafeSpinLock<crate::ipv6::exception::ExceptionTable<PathMtu>> =
    IrqSafeSpinLock::new(crate::ipv6::exception::ExceptionTable::new());

/// `net->ipv6.sysctl.ip6_rt_mtu_expires`: a path MTU is forgotten after ten
/// minutes, and the path tried with the interface's again (RFC 8201 §5.3).
const PMTU_EXPIRES_NS: u64 = 600 * 1_000_000_000;

static NEXT_FRAGMENT_ID: AtomicU32 = AtomicU32::new(1);

/// RFC 8200 §4.5: reassembly not complete within 60 seconds of the
/// first-arriving fragment must be abandoned.
pub const FRAG_REASSEMBLY_TIMEOUT_NS: u64 = 60_000_000_000;

/// Process a fragment. Returns the completed reassembly, if any,
/// plus the reassemblies abandoned by the 60 s timeout while
/// processing it (see [`ExpiredReassembly`]).
///
/// `invoking_packet` is this fragment's full IPv6 packet as received
/// (header + Fragment header + payload); the offset-0 fragment's copy
/// is retained (capped at the minimum IPv6 MTU) as the invoking
/// packet for a later Time Exceeded. Callers that do not have the
/// packet (unit tests) pass `&[]` and get no timeout error for it.
pub fn process_fragment(
    src: [u8; 16],
    dst: [u8; 16],
    frag_hdr: &[u8],
    fragment_payload: &[u8],
    invoking_packet: &[u8],
) -> (Option<(u8, Vec<u8>)>, Vec<ExpiredReassembly>) {
    let now = narf_scheduler::narf_time::monotonic_ns();
    process_fragment_at(now, src, dst, frag_hdr, fragment_payload, invoking_packet)
}

/// [`process_fragment`] with an explicit clock, so the reassembly timeout
/// can be exercised deterministically.
#[doc(hidden)]
pub fn process_fragment_at(
    now_ns: u64,
    src: [u8; 16],
    dst: [u8; 16],
    frag_hdr: &[u8],
    fragment_payload: &[u8],
    invoking_packet: &[u8],
) -> (Option<(u8, Vec<u8>)>, Vec<ExpiredReassembly>) {
    let (done, expired) = process_fragment_csum_at(
        now_ns,
        src,
        dst,
        frag_hdr,
        fragment_payload,
        invoking_packet,
        false,
    );
    (done.map(|(nh, body, _)| (nh, body)), expired)
}

/// A reassembly [`process_fragment_csum_at`] completed: the next header,
/// the reassembled payload, and whether the datagram keeps
/// `CHECKSUM_UNNECESSARY`.
pub type ReassembledCsum = (u8, Vec<u8>, bool);

/// [`process_fragment_at`] for a fragment whose skb is
/// `CHECKSUM_UNNECESSARY` (`csum_unnecessary`). The completed reassembly
/// also says whether it keeps `CHECKSUM_UNNECESSARY`: only when every
/// fragment had it (`ip6_frag_reasm` → `inet_frag_reasm_finish`).
#[doc(hidden)]
pub fn process_fragment_csum_at(
    now_ns: u64,
    src: [u8; 16],
    dst: [u8; 16],
    frag_hdr: &[u8],
    fragment_payload: &[u8],
    invoking_packet: &[u8],
    csum_unnecessary: bool,
) -> (Option<ReassembledCsum>, Vec<ExpiredReassembly>) {
    process_fragment_in(
        now_ns,
        Fragment6 {
            net_ns_id: 0,
            iface: "",
            ifindex: 0,
            src,
            dst,
            header: frag_hdr,
            payload: fragment_payload,
            invoking: invoking_packet,
            csum_unnecessary,
        },
    )
}

/// A received fragment.
#[derive(Copy, Clone, Debug)]
pub(crate) struct Fragment6<'a> {
    /// The network namespace and interface it arrived on.
    pub(crate) net_ns_id: u64,
    pub(crate) iface: &'a str,
    pub(crate) ifindex: u32,
    pub(crate) src: [u8; 16],
    pub(crate) dst: [u8; 16],
    /// The Fragment header, and what follows it.
    pub(crate) header: &'a [u8],
    pub(crate) payload: &'a [u8],
    /// The whole packet, for a later Time Exceeded; empty for none.
    pub(crate) invoking: &'a [u8],
    pub(crate) csum_unnecessary: bool,
}

/// [`reassemble_in`] of a packet whose first header is the Fragment header.
pub(crate) fn process_fragment_in(
    now_ns: u64,
    fragment: Fragment6<'_>,
) -> (Option<ReassembledCsum>, Vec<ExpiredReassembly>) {
    let (done, expired) = reassemble_in(now_ns, fragment, (NEXT_HEADER_FRAGMENT, &[]));
    (done.map(|(datagram, _)| datagram), expired)
}

/// `ipv6_frag_rcv`, `ip6_frag_queue` and `ip6_frag_reasm`, for a fragment with the
/// headers `before` ahead of the Fragment header, the first of which is of `protocol`.
#[inline(never)]
fn reassemble_in(
    now_ns: u64,
    fragment: Fragment6<'_>,
    (protocol, before): (u8, &[u8]),
) -> (
    Option<(ReassembledCsum, Unfragmented)>,
    Vec<ExpiredReassembly>,
) {
    let Fragment6 {
        net_ns_id,
        header,
        payload,
        ..
    } = fragment;
    if header.len() < 8 {
        return (None, Vec::new());
    }
    let nh = header[0];
    let offset_word = u16::from_be_bytes([header[2], header[3]]);
    // Offset is in 8-octet units (top 13 bits); bit 0 = more-fragments.
    let offset = usize::from(offset_word & 0xFFF8);
    let more = (offset_word & 0x0001) != 0;
    // RFC 6946 §4: a packet that is whole despite its Fragment header is
    // taken by itself, whatever is being reassembled under the same key.
    let max_size = (IPV6_HDR_LEN + before.len() + 8 + payload.len()) as u32;
    if offset == 0 && !more {
        let whole = (nh, payload.to_vec(), fragment.csum_unnecessary);
        let rest = Unfragmented {
            before: before.to_vec(),
            protocol,
            max_size,
        };
        return (Some((whole, rest)), Vec::new());
    }
    // `fq_find`: only these addresses are the interface's own.
    let link_scoped = fragment.dst[0] == 0xff
        || crate::ipv6::addrs::scope_of(&fragment.dst) == crate::ipv6::addrs::AddrScope::LinkLocal;
    let key = FragKey {
        src: fragment.src,
        dst: fragment.dst,
        id: u32::from_be_bytes([header[4], header[5], header[6], header[7]]),
        iif: if link_scoped { fragment.ifindex } else { 0 },
    };

    // RFC 8200 §4.5: a fragment whose offset + length exceeds 65535 is
    // discarded, and so is a non-final fragment whose length is not a
    // multiple of 8 octets.
    let end = offset + payload.len();
    if end > usize::from(u16::MAX) || (more && payload.len() % 8 != 0) {
        return (None, Vec::new());
    }

    let mut expired = TcbChunks::new();
    let mut started = None;
    let done = {
        let mut all = FRAGS.lock();
        let frags = all.entry(net_ns_id).or_default();
        // Abandon reassemblies that outlived the 60 s window; the timer
        // ([`expire_reassemblies`]) does the same when no fragment comes.
        frags.expire(
            net_ns_id,
            |b| now_ns.saturating_sub(b.first_ns) >= FRAG_REASSEMBLY_TIMEOUT_NS,
            &mut expired,
        );
        // `inet_frag_find`: over the threshold nothing is looked up or
        // created.
        if frags.mem > IPV6_FRAG_HIGH_THRESH {
            None
        } else {
            if let crate::tcb_map::Entry::Vacant(slot) = frags.queues.entry(key) {
                let deadline_ns = narf_scheduler::narf_time::monotonic_ns()
                    .saturating_add(FRAG_REASSEMBLY_TIMEOUT_NS);
                started = Some(deadline_ns);
                let age = frags.next_age;
                frags.next_age += 1;
                let mem = core::mem::size_of::<FragBuf>();
                frags.mem += mem;
                frags.by_age.insert(age, key);
                slot.insert(FragBuf {
                    runs: crate::ip_fragment::Runs::new(),
                    sec_path: SecPathSas::default(),
                    len: 0,
                    meat: 0,
                    nh: 0,
                    first_ns: now_ns,
                    deadline_ns,
                    first_in: false,
                    last_in: false,
                    iface: String::new(),
                    invoking: Vec::new(),
                    csum_none: false,
                    mem,
                    age,
                    of_first: Unfragmented::default(),
                });
            }
            if let Some(buf) = frags.queues.get_mut(&key) {
                let first = &mut buf.of_first;
                first.max_size = first.max_size.max(max_size);
                if offset == 0 && first.before.is_empty() {
                    first.before = before.to_vec();
                    first.protocol = protocol;
                    buf.mem += before.len();
                    frags.mem += before.len();
                }
            }
            queue_fragment(frags, &key, &fragment, nh, offset, end, more)
        }
    };
    if let Some(deadline_ns) = started {
        crate::ipv6::timer::arm_at(deadline_ns);
    }
    let done = done.and_then(|buf| {
        let whole = crate::ip_fragment::assemble(&[], &buf.runs, buf.len);
        if whole.is_none() {
            mib::of(net_ns_id, fragment.iface).ip(Ip6::ReasmFails, 1);
        }
        Some(((buf.nh, whole?, !buf.csum_none), buf.of_first))
    });
    (done, expired.into_iter().collect())
}

/// `ip6_frag_queue`: enter `fragment`, the bytes `offset..end` of the
/// datagram `key`, and take the datagram when that completes it.
fn queue_fragment(
    frags: &mut Frags6,
    key: &FragKey,
    fragment: &Fragment6<'_>,
    nh: u8,
    offset: usize,
    end: usize,
    more: bool,
) -> Option<FragBuf> {
    let buf = frags.queues.get_mut(key)?;
    // A last fragment that disagrees with an earlier one about where the
    // datagram ends or ends before data already here, a piece reaching past
    // a known end, and an empty one cannot belong to one consistent datagram.
    let inconsistent = if more {
        buf.last_in && end > buf.len
    } else {
        end < buf.len || (buf.last_in && end != buf.len)
    };
    if inconsistent || end == offset {
        frags.remove(key);
        return None;
    }
    let inserted = crate::ip_fragment::queue_insert(
        &mut buf.runs,
        &mut buf.sec_path,
        current_sas(),
        offset,
        end,
        fragment.payload,
    );
    match inserted {
        crate::ip_fragment::Insert::Ok => {}
        crate::ip_fragment::Insert::Dup | crate::ip_fragment::Insert::NoMemory => return None,
        // RFC 5722 / RFC 8200 §4.5: overlapping fragments abandon the whole
        // reassembly, and so do those of one datagram that came through
        // different SAs.
        crate::ip_fragment::Insert::Overlap | crate::ip_fragment::Insert::MixedSecPath => {
            frags.remove(key);
            return None;
        }
    }
    buf.last_in |= !more;
    buf.len = buf.len.max(end);
    buf.meat += end - offset;
    buf.csum_none |= !fragment.csum_unnecessary;
    if buf.iface != fragment.iface {
        buf.iface = String::from(fragment.iface);
    }
    let mut charge = IPV6_HDR_LEN + 8 + (end - offset) + crate::raw_sock::SKB_TRUESIZE_OVERHEAD;
    if offset == 0 {
        buf.nh = nh;
        buf.first_in = true;
        // Retain the first fragment's full packet (capped at the minimum
        // IPv6 MTU — the §2.4(c) quote bound never needs more) as the
        // invoking packet for a later Time Exceeded.
        let cap = fragment.invoking.len().min(crate::pkt_ipv6::ICMPV6_MIN_MTU);
        buf.invoking = fragment.invoking[..cap].to_vec();
        charge += cap;
    }
    buf.mem += charge;
    frags.mem += charge;
    if !(buf.first_in && buf.last_in && buf.meat == buf.len) {
        return None;
    }
    frags.remove(key)
}

/// `ip6_frag_expire`: abandon every reassembly that has not completed within
/// 60 seconds and tell its sender. Returns when the next one is due.
pub(crate) fn expire_reassemblies(now_ns: u64) -> Option<u64> {
    let mut expired = TcbChunks::new();
    let next = {
        let mut all = FRAGS.lock();
        for (net_ns_id, frags) in all.iter_mut() {
            frags.expire(*net_ns_id, |b| now_ns >= b.deadline_ns, &mut expired);
        }
        all.values()
            .filter_map(|frags| frags.queues.get(frags.by_age.values().next()?))
            .map(|oldest| oldest.deadline_ns)
            .min()
    };
    expired.iter().for_each(send_reassembly_timeout);
    next
}

/// #1727(c): Time Exceeded code 1 for a reassembly that timed out (Linux
/// `ip6_expire_frag_queue`), in the namespace and by the interface its
/// fragments came from. It goes through `send_icmp6_error_in` (§2.4(e)/(f)
/// apply). A failure drops silently: the fragments are already gone.
#[inline(never)]
fn send_reassembly_timeout(e: &ExpiredReassembly) {
    let counters = mib::of(e.net_ns_id, &e.iface);
    counters.ip(Ip6::ReasmTimeout, 1);
    counters.ip(Ip6::ReasmFails, 1);
    let _ = send_icmp6_error_in(
        e.net_ns_id,
        &e.iface,
        e.dst,
        Icmp6ErrorKind::TimeExceeded(1),
        &e.invoking,
    );
}

/// `fqdir_exit`: a dead namespace's reassemblies are freed without an error.
pub(crate) fn remove_namespace_reassemblies(net_ns_id: u64) {
    let gone = FRAGS.lock().remove(&net_ns_id);
    drop(gone);
}

/// Unfinished reassemblies in `net_ns_id` and the memory they use.
pub fn reassembly_usage_in(net_ns_id: u64) -> (usize, usize) {
    FRAGS
        .lock()
        .get(&net_ns_id)
        .map_or((0, 0), |frags| (frags.queues.len(), frags.mem))
}

/// Addressing and L4 payload for an outbound IPv6 frame.
#[derive(Debug)]
pub struct Ipv6FrameSpec<'a> {
    pub src_mac: [u8; 6],
    pub dst_mac: [u8; 6],
    pub src_ip: [u8; 16],
    pub dst_ip: [u8; 16],
    pub next_header: u8,
    pub hop_limit: u8,
    pub body: &'a [u8],
}

/// Build an outbound IPv6 frame at L2: writes Ethernet header,
/// IPv6 fixed header, and the L4 body. Returns the byte count
/// written into `out`. `dst_mac` must be either a unicast (resolved
/// via NDP) or a multicast-mapped MAC.
/// [`build_frame`] into a buffer of exactly the frame's length (a transmit
/// buffer from `NetIfaceSnapshot::tx_buf`).
fn build_frame_into(out: &mut [u8], spec: Ipv6FrameSpec<'_>) {
    let Ipv6FrameSpec {
        src_mac,
        dst_mac,
        src_ip,
        dst_ip,
        next_header,
        hop_limit,
        body,
    } = spec;
    let _ = write_eth_header(out, dst_mac, src_mac, ETHERTYPE_IPV6);
    let ip = Ipv6Header {
        version: 6,
        traffic_class: 0,
        flow_label: 0,
        payload_length: body.len() as u16,
        next_header,
        hop_limit,
        src_ip,
        dst_ip,
    };
    out[ETH_HDR_LEN..ETH_HDR_LEN + IPV6_HDR_LEN].copy_from_slice(&ip.encode());
    out[ETH_HDR_LEN + IPV6_HDR_LEN..].copy_from_slice(body);
}

/// `ip6_output`: whether a packet out of `iface` is dropped, because IPv6 is disabled on
/// it. The sender is not told.
pub(crate) fn is_discarded(iface: &crate::iface::NetIfaceSnapshot) -> bool {
    let discarded = crate::ipv6::conf::is_disabled(iface.net_ns_id, &iface.name);
    if discarded {
        mib::of(iface.net_ns_id, &iface.name).ip(Ip6::OutDiscards, 1);
    }
    discarded
}

/// `ip6_finish_output2` for a packet that leaves whole: built straight in a
/// buffer of the zero-copy pool of the queue the driver picks
/// (`NetIfaceSnapshot::tx_buf` on the flow, ports read from a UDP body),
/// with the traffic class and the flow label (`flowinfo`), and sent with
/// `skb->priority` and the packet's `SO_TIMESTAMPING` request, which the
/// frame carries ([`crate::sock_tstamp::xmit_buf_tstamped`]).
fn xmit_ipv6_tstamped(
    iface: &crate::iface::NetIfaceSnapshot,
    spec: Ipv6FrameSpec<'_>,
    flowinfo: u32,
    meta: crate::TxMeta,
    info: crate::iface::TxSkbInfo,
    tstamp: Option<&crate::sock_tstamp::TxReq>,
) -> Result<(), ()> {
    if is_discarded(iface) {
        return Ok(());
    }
    let len = ETH_HDR_LEN + IPV6_HDR_LEN + spec.body.len();
    mib::of(iface.net_ns_id, &iface.name).sent(
        len - ETH_HDR_LEN,
        spec.dst_ip[0] == 0xff,
        spec.next_header != NEXT_HEADER_FRAGMENT,
    );
    let (sport, dport) = if spec.next_header == NEXT_HEADER_UDP && spec.body.len() >= 4 {
        (
            u16::from_be_bytes([spec.body[0], spec.body[1]]),
            u16::from_be_bytes([spec.body[2], spec.body[3]]),
        )
    } else {
        (0, 0)
    };
    let probe =
        crate::rss::flow_probe_ipv6(spec.src_ip, spec.dst_ip, spec.next_header, sport, dport);
    let mut frame = iface.tx_buf(len, &probe, info);
    build_frame_into(&mut frame, spec);
    apply_flowinfo(&mut frame, flowinfo);
    crate::sock_tstamp::xmit_buf_tstamped(iface, frame, meta, info, tstamp)
}

pub fn build_frame(out: &mut Vec<u8>, spec: Ipv6FrameSpec<'_>) -> usize {
    let Ipv6FrameSpec {
        src_mac,
        dst_mac,
        src_ip,
        dst_ip,
        next_header,
        hop_limit,
        body,
    } = spec;
    out.clear();
    out.reserve(ETH_HDR_LEN + IPV6_HDR_LEN + body.len());
    // L2.
    out.resize(ETH_HDR_LEN, 0);
    let _ = write_eth_header(out, dst_mac, src_mac, ETHERTYPE_IPV6);
    // IPv6.
    let ip = Ipv6Header {
        version: 6,
        traffic_class: 0,
        flow_label: 0,
        payload_length: body.len() as u16,
        next_header,
        hop_limit,
        src_ip,
        dst_ip,
    };
    out.extend_from_slice(&ip.encode());
    out.extend_from_slice(body);
    out.len()
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Udp6SendError {
    MessageTooLong,
    NetworkUnreachable,
    NeighborPending,
    NoSourceAddress,
    DeviceFailure,
    /// The errno of a rule that refuses the datagram.
    Refused(i32),
    /// `udp_v6_send_skb`'s -EINVAL for a GSO send: more than
    /// `UDP_MAX_SEGMENTS` segments, or `UDP_NO_CHECK6_TX` set.
    GsoInvalid,
    /// A netfilter rule dropped the datagram on its way out (-EPERM).
    NotPermitted,
}

/// Per-send UDP transmit options for [`send_udp`].
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct Udp6TxOpts {
    /// UDP GSO segment size (`UDP_SEGMENT`); 0 sends one datagram.
    pub gso_size: u16,
    /// `UDP_NO_CHECK6_TX`: send a zero UDP checksum (RFC 6935), which
    /// `udp_v6_send_skb` permits only without GSO.
    pub no_check6_tx: bool,
    /// `skb->priority`: `ipc6.sockc.priority` (`sk_priority`, or this
    /// send's `SO_PRIORITY` cmsg), set by `ip6_make_skb`.
    pub priority: u32,
    /// `SCM_TXTIME` launch time as a monotonic EDT (`skb->tstamp`);
    /// 0 = send at once. See `udp_sock::UdpOptions::edt_ns`.
    pub edt_ns: u64,
    /// `fl6->saddr`: the source that the socket is bound to or the send names,
    /// by which one of several equal routes is taken; 0 where the source comes
    /// from the route.
    pub route_src: [u8; 16],
    /// `flowi6_mark` and `flowi6_uid`: the mark and the user of the socket, by
    /// which the rules route the datagram.
    pub mark: u32,
    pub uid: u32,
    /// The hop limit is that of the device instead of the one that was given
    /// (`ip6_sk_dst_hoplimit` without `IPV6_UNICAST_HOPS`).
    pub device_hop_limit: bool,
    /// Whether the datagram is given a flow label.
    pub auto_label: flowlabel::Auto,
}

/// A UDP segment awaiting neighbor resolution.
#[derive(Debug)]
struct PendingUdp6 {
    source: [u8; 16],
    destination: [u8; 16],
    hop_limit: u8,
    traffic_class: u8,
    udp: Vec<u8>,
    /// What of the datagram is left to the device.
    meta: crate::TxMeta,
    mtu: u32,
    may_fragment: bool,
    headers: TxHeaders,
    priority: u32,
    /// The datagram's `SO_TIMESTAMPING` request, on its first segment.
    tstamp: Option<crate::sock_tstamp::TxReq>,
    /// `skb->tstamp` EDT (`SCM_TXTIME`), on every segment.
    edt_ns: u64,
}

/// A packet on a neighbour's queue. Boxed, so that what sends it does not have it on the
/// stack: that may receive the packet too.
enum Pending6 {
    Udp(Box<PendingUdp6>),
    Icmp(Box<PendingIcmp6>),
    /// What its sender does once the neighbour answers, or does not
    /// ([`neigh_output6`]).
    Cont(NeighCont),
}

/// `nd_tbl`'s waiting packets, with the limits of `arp_tbl`'s.
static PENDING6: IrqSafeSpinLock<PendingTable<[u8; 16], Pending6>> =
    IrqSafeSpinLock::new(PendingTable::new());

/// Queue `packet`, of `len` bytes, on `neighbor` until it answers
/// ([`neighbor_resolved`]) or is given up ([`neighbor_failed`]): the caller
/// starts its resolution next (`__neigh_event_send`).
fn queue_pending6(net_ns_id: u64, iface: &str, neighbor: [u8; 16], len: usize, packet: Pending6) {
    let key = (net_ns_id, String::from(iface), neighbor);
    let (dropped, overflowed) = PENDING6.lock().push(key, len, packet);
    drop(dropped);
    if let Some((ns, name, ip)) = overflowed {
        ndp::neigh_forget_incomplete_in(ns, &name, &ip);
    }
}

/// `neigh_output` for a caller that builds its own frames: run `cont` with the
/// link-layer address of `neighbor` now if it is known, else queue it, `len`
/// bytes, and ask for the address from `source`. The answer runs it; so does
/// the neighbour's failure, with `None`.
#[inline(never)]
pub(crate) fn neigh_output6(
    net_ns_id: u64,
    iface_name: &str,
    source: [u8; 16],
    neighbor: [u8; 16],
    len: usize,
    cont: NeighCont,
) {
    if let Some(mac) = ndp::neigh_lookup_in(net_ns_id, iface_name, &neighbor) {
        cont(Some(mac));
        return;
    }
    queue_pending6(net_ns_id, iface_name, neighbor, len, Pending6::Cont(cont));
    start_neighbor_resolution(net_ns_id, iface_name, source, neighbor);
}

/// Whether a packet waits for `neighbor`.
pub(crate) fn has_pending6(net_ns_id: u64, iface_name: &str, neighbor: [u8; 16]) -> bool {
    PENDING6
        .lock()
        .contains(&(net_ns_id, String::from(iface_name), neighbor))
}

/// `neigh_destroy`: the packets that wait for `neighbor` are freed
/// (`arp_queue`), and nobody is told.
pub(crate) fn drop_pending6(net_ns_id: u64, iface_name: String, neighbor: [u8; 16]) {
    let queue = PENDING6.lock().remove(&(net_ns_id, iface_name, neighbor));
    drop(queue);
}

/// The Destination Unreachable about an ICMPv6 message whose neighbour is
/// silent, to this host's raw ICMPv6 sockets (`rawv6_local_deliver`): `ping`
/// reads it there. There is none about an ICMPv6 error (`is_ineligible`).
#[inline(never)]
fn report_unreachable_icmp6(net_ns_id: u64, ifindex: u32, packet: &PendingIcmp6) {
    const INFORMATIONAL: u8 = 0x80;
    let is_error = |body: &[u8]| body.first().is_none_or(|typ| typ & INFORMATIONAL == 0);
    if packet.protocol != NEXT_HEADER_ICMPV6 || is_error(&packet.body) {
        return;
    }
    let quoted = packet.headers.whole(
        &packet.source,
        &packet.destination,
        NEXT_HEADER_ICMPV6,
        packet.hop_limit,
        packet.traffic_class,
        &packet.body,
    );
    let code = crate::pkt_ipv6::ICMPV6_DU_ADDR_UNREACHABLE;
    let mut error = crate::pkt_ipv6::destination_unreachable(code, &quoted);
    if let Some(field) = error.get_mut(2..4) {
        field.fill(0);
        let sum = icmp6_checksum(packet.source, packet.source, &error);
        error[2..4].copy_from_slice(&sum.to_be_bytes());
    }
    icmp6_sock::on_rx_on(
        net_ns_id,
        ifindex,
        crate::ipv6::conf::hop_limit(net_ns_id, "lo"),
        packet.source,
        packet.source,
        ICMPV6_DESTINATION_UNREACHABLE,
        code,
        &error,
    );
}

/// `neigh_invalidate`: `neighbor` did not answer, or was removed. The packets
/// that wait for it are dropped and their sockets told (`ndisc_error_report` →
/// `ip6_link_failure`: Destination Unreachable, address unreachable, from this
/// host to itself).
#[inline(never)]
pub(crate) fn neighbor_failed(net_ns_id: u64, iface_name: &str, neighbor: [u8; 16]) {
    /// What an ICMPv6 error quotes of a packet behind its IPv6 header.
    const MAX_QUOTED: usize = crate::pkt_ipv6::ICMPV6_MAX_INVOKING_LEN - IPV6_HDR_LEN;
    let key = (net_ns_id, String::from(iface_name), neighbor);
    let queue = PENDING6.lock().remove(&key);
    let Some(queue) = queue else {
        return;
    };
    let ifindex = crate::iface::lookup_in(net_ns_id, iface_name).map_or(0, |entry| entry.ifindex);
    let hop_limit = crate::ipv6::conf::hop_limit(net_ns_id, "lo");
    for packet in queue.into_frames() {
        match packet {
            Pending6::Udp(packet) => notify_udp6_error(
                net_ns_id,
                ErrorRx::now(packet.source, ifindex, hop_limit, 0),
                packet.source,
                [
                    ICMPV6_DESTINATION_UNREACHABLE,
                    crate::pkt_ipv6::ICMPV6_DU_ADDR_UNREACHABLE,
                ],
                0,
                (packet.source, packet.destination),
                &packet.udp[..packet.udp.len().min(MAX_QUOTED)],
            ),
            Pending6::Icmp(packet) => report_unreachable_icmp6(net_ns_id, ifindex, &packet),
            Pending6::Cont(cont) => cont(None),
        }
    }
}

/// `neigh_update`: `neighbor` answered with `mac`; send what waits for it.
pub fn neighbor_resolved(net_ns_id: u64, iface_name: &str, neighbor: [u8; 16], mac: [u8; 6]) {
    crate::ipv6::route::neighbour_answered(net_ns_id, iface_name, &neighbor);
    let key = (net_ns_id, String::from(iface_name), neighbor);
    let queue = PENDING6.lock().remove(&key);
    let (Some(queue), Some(iface)) = (queue, crate::iface::lookup_in(net_ns_id, iface_name)) else {
        return;
    };
    for packet in queue.into_frames() {
        match packet {
            Pending6::Udp(packet) => {
                let _ = emit_udp6(
                    &iface,
                    mac,
                    packet.source,
                    packet.destination,
                    packet.hop_limit,
                    packet.traffic_class,
                    &packet.udp,
                    packet.meta,
                    packet.mtu,
                    packet.may_fragment,
                    &packet.headers,
                    packet.priority,
                    packet.edt_ns,
                    packet.tstamp.as_ref(),
                );
            }
            Pending6::Icmp(packet) => {
                let _ = xmit_icmp6(
                    &iface,
                    mac,
                    packet.source,
                    packet.destination,
                    (packet.hop_limit, packet.traffic_class),
                    &packet.headers,
                    packet.protocol,
                    &packet.body,
                    packet.mtu,
                    packet.priority,
                    packet.tstamp.as_ref(),
                );
            }
            Pending6::Cont(cont) => cont(Some(mac)),
        }
    }
}

pub(crate) fn remove_namespace(net_ns_id: u64) {
    let gone = PENDING6.lock().remove_where(|(ns, _, _)| *ns == net_ns_id);
    drop(gone);
    PMTU.lock().retain(|(ns, _), _| *ns != net_ns_id);
}

/// Drop the packets that wait for a neighbour on an interface that is
/// unregistered. Out of line, as [`crate::arp_cache::remove_interface`].
#[inline(never)]
pub(crate) fn remove_interface(iface_name: &str) {
    let gone = PENDING6
        .lock()
        .remove_where(|(_, name, _)| name == iface_name);
    drop(gone);
}

#[doc(hidden)]
pub fn __pending_udp6_test_insert(net_ns_id: u64, iface: &str, neighbor: [u8; 16]) {
    let packet = PendingUdp6 {
        source: [0; 16],
        destination: neighbor,
        hop_limit: 64,
        traffic_class: 0,
        udp: alloc::vec![0; 8],
        meta: crate::TxMeta::plain(),
        mtu: 1280,
        may_fragment: false,
        headers: TxHeaders::default(),
        priority: 0,
        tstamp: None,
        edt_ns: 0,
    };
    queue_pending6(
        net_ns_id,
        iface,
        neighbor,
        8,
        Pending6::Udp(Box::new(packet)),
    );
}

#[doc(hidden)]
pub fn __pending_udp6_test_count(net_ns_id: u64) -> usize {
    PENDING6
        .lock()
        .frames()
        .filter(|((ns, _, _), packet)| *ns == net_ns_id && matches!(packet, Pending6::Udp(_)))
        .count()
}

/// A complete ICMPv6 message awaiting neighbor resolution — the
/// ICMPv6 half of the pending queues above (`send_icmp6_in`
/// queues here; `neighbor_resolved` flushes). ICMPv6 messages are
/// never fragmented, so there is no MTU/fragment state to carry.
#[derive(Debug)]
struct PendingIcmp6 {
    source: [u8; 16],
    destination: [u8; 16],
    hop_limit: u8,
    traffic_class: u8,
    headers: TxHeaders,
    /// ICMPv6, or that of a raw socket.
    protocol: u8,
    body: Vec<u8>,
    mtu: MtuBy,
    priority: u32,
    /// The `SO_TIMESTAMPING` request of the message.
    tstamp: Option<crate::sock_tstamp::TxReq>,
}

#[doc(hidden)]
pub fn __pending_icmp6_test_count(net_ns_id: u64) -> usize {
    PENDING6
        .lock()
        .frames()
        .filter(|((ns, _, _), packet)| *ns == net_ns_id && matches!(packet, Pending6::Icmp(_)))
        .count()
}

/// Build an IPv6 UDP segment, including its mandatory pseudo-header checksum.
pub fn build_udp_segment(
    source: [u8; 16],
    destination: [u8; 16],
    source_port: u16,
    destination_port: u16,
    payload: &[u8],
) -> Result<Vec<u8>, Udp6SendError> {
    const UDP_HDR_LEN: usize = 8;
    if payload.len() > u16::MAX as usize - UDP_HDR_LEN {
        return Err(Udp6SendError::MessageTooLong);
    }
    let udp_len = UDP_HDR_LEN + payload.len();
    let mut udp = Vec::with_capacity(udp_len);
    udp.extend_from_slice(&source_port.to_be_bytes());
    udp.extend_from_slice(&destination_port.to_be_bytes());
    udp.extend_from_slice(&(udp_len as u16).to_be_bytes());
    udp.extend_from_slice(&[0, 0]);
    udp.extend_from_slice(payload);
    let checksum = pseudo_checksum(source, destination, NEXT_HEADER_UDP, &udp);
    let checksum = if checksum == 0 { 0xffff } else { checksum };
    udp[6..8].copy_from_slice(&checksum.to_be_bytes());
    Ok(udp)
}

/// Route and emit one IPv6 UDP datagram. A missing NDP entry queues the
/// complete UDP segment until a Neighbor Advertisement supplies the MAC.
#[allow(clippy::too_many_arguments)]
pub fn send_udp(
    net_ns_id: u64,
    source: Option<[u8; 16]>,
    source_port: u16,
    destination: [u8; 16],
    destination_port: u16,
    payload: &[u8],
    bound_ifindex: u32,
    hop_limit: u8,
    traffic_class: u8,
    socket_mtu: Option<u32>,
    mtu_discover: u32,
    dontfrag: bool,
    tx: Udp6TxOpts,
) -> Result<usize, Udp6SendError> {
    send_udp_tstamped(
        net_ns_id,
        source,
        source_port,
        destination,
        destination_port,
        payload,
        bound_ifindex,
        hop_limit,
        traffic_class,
        socket_mtu,
        mtu_discover,
        dontfrag,
        &TxHeaders::default(),
        tx,
        None,
    )
}

/// [`send_udp`] with the datagram's `SO_TIMESTAMPING` request (`ip6_setup_cork`
/// → `cork->base.tx_flags`, the key `__ip6_append_data` took): it rides the
/// datagram's first skb — its first fragment, its first GSO segment. `headers` are
/// the flow label and the extension headers of the datagram.
#[allow(clippy::too_many_arguments)]
pub fn send_udp_tstamped(
    net_ns_id: u64,
    source: Option<[u8; 16]>,
    source_port: u16,
    destination: [u8; 16],
    destination_port: u16,
    payload: &[u8],
    bound_ifindex: u32,
    hop_limit: u8,
    traffic_class: u8,
    socket_mtu: Option<u32>,
    mtu_discover: u32,
    dontfrag: bool,
    headers: &TxHeaders,
    tx: Udp6TxOpts,
    tstamp: Option<crate::sock_tstamp::TxReq>,
) -> Result<usize, Udp6SendError> {
    // `fl6_update_dst`: with a routing header the datagram is routed to the first
    // node of it.
    let last = destination;
    let destination = headers.first_hop(&last);
    let scoped_iface = if bound_ifindex == 0 {
        None
    } else {
        crate::iface::snapshot_all_in(net_ns_id)
            .into_iter()
            .find(|entry| crate::iface::ifindex_of(&entry.name) == Some(bound_ifindex))
            .map(|entry| entry.name)
    };
    if bound_ifindex != 0 && scoped_iface.is_none() {
        return Err(Udp6SendError::NetworkUnreachable);
    }
    let flow = crate::ipv6::route::Flow6 {
        by: crate::route::RouteBy {
            mark: tx.mark,
            uid: tx.uid,
            tos: traffic_class,
        },
        src: tx.route_src,
        proto: NEXT_HEADER_UDP,
        sport: source_port,
        dport: destination_port,
        ..Default::default()
    };
    let next_hop =
        crate::ipv6::route::find_in(net_ns_id, &destination, scoped_iface.as_deref(), &flow)
            .map_err(|why| why.map_or(Udp6SendError::NetworkUnreachable, Udp6SendError::Refused))?;
    let (iface_name, neighbor_ip) = match next_hop {
        crate::ipv6::route::NextHop::Direct(iface) => (iface, destination),
        crate::ipv6::route::NextHop::Gateway { iface, gateway } => (iface, gateway),
        crate::ipv6::route::NextHop::Unreachable => return Err(Udp6SendError::NetworkUnreachable),
    };
    let iface =
        crate::iface::lookup_in(net_ns_id, &iface_name).ok_or(Udp6SendError::NetworkUnreachable)?;
    let source = match source {
        Some(addr) if addr != [0; 16] => addr,
        _ => crate::ipv6::addrs::source_for(net_ns_id, &iface_name, &destination)
            .ok_or(Udp6SendError::NoSourceAddress)?,
    };
    if payload.len() > u16::MAX as usize - 8 {
        return Err(Udp6SendError::MessageTooLong);
    }
    let route = crate::ipv6::route::packet_metrics_in(net_ns_id, &destination, &iface_name, &flow);
    let hop_limit = if tx.device_hop_limit {
        route.hop_limit6(net_ns_id, &iface_name)
    } else {
        hop_limit
    };
    let path_mtu =
        path_mtu_by(&iface, &destination, &route).min(socket_mtu.unwrap_or(u32::MAX).max(1280));
    let may_fragment = !dontfrag && (mtu_discover < 2 || mtu_discover == 5);
    // `ip6_setup_cork`: from IPV6_PMTUDISC_PROBE on, the device alone counts.
    let path_mtu = if mtu_discover < 3 {
        path_mtu
    } else {
        iface.mtu.min(socket_mtu.unwrap_or(u32::MAX).max(1280))
    };
    // A GSO send is appended against IP6_MAX_MTU (`__ip6_append_data`), then
    // `udp_v6_send_skb` checks each segment against the cork's fragsize.
    let segment = if tx.gso_size != 0 {
        match crate::udp_gso::gso_check(
            IPV6_HDR_LEN + headers.len(),
            payload.len(),
            tx.gso_size,
            path_mtu,
            tx.no_check6_tx,
        ) {
            Ok(split) => split,
            Err(crate::udp_gso::GsoError::MsgSize) => return Err(Udp6SendError::MessageTooLong),
            Err(crate::udp_gso::GsoError::Invalid) => return Err(Udp6SendError::GsoInvalid),
        }
    } else {
        if IPV6_HDR_LEN + headers.len() + 8 + payload.len() > path_mtu as usize && !may_fragment {
            return Err(Udp6SendError::MessageTooLong);
        }
        false
    };
    // `udp6_hwcsum`: the device cuts the datagram and sums each piece, or sums
    // it. IPsec has to have it finished. Behind extension headers it is summed
    // here, unless it is to be cut (`__ip6_append_data`).
    let ip_len = IPV6_HDR_LEN + headers.len() + 8 + payload.len();
    let ready = crate::xfrm::active();
    let whole = segment && !ready && ETH_HDR_LEN + ip_len <= iface.offloads.max_uso_bytes as usize;
    let unsummed = !segment
        && !ready
        && headers.is_empty()
        && !tx.no_check6_tx
        && iface.offloads.tx_udp_checksum
        && ip_len <= path_mtu as usize;
    let mut meta = crate::TxMeta::plain();
    // `__udp_gso_segment`: every segment is a datagram with its own UDP
    // header and full checksum.
    let mut udps = Vec::new();
    if segment && !whole {
        for chunk in crate::udp_gso::segment_payload(payload, usize::from(tx.gso_size)) {
            udps.push(build_udp_segment(
                source,
                last,
                source_port,
                destination_port,
                chunk,
            )?);
        }
    } else {
        let mut udp = build_udp_segment(source, last, source_port, destination_port, payload)?;
        if tx.no_check6_tx {
            // `udp_v6_send_skb`: CHECKSUM_NONE leaves `uh->check` zero.
            udp[6..8].copy_from_slice(&[0, 0]);
        }
        if whole || unsummed {
            meta = crate::TxMeta {
                tso_mss: whole.then_some(tx.gso_size),
                ..crate::TxMeta::with_csum(crate::L4CsumKind::Udp)
            };
            let len = udp.len() as u32;
            let seed = crate::pkt_ipv6::pseudo_seed(source, last, NEXT_HEADER_UDP, len);
            udp[6..8].copy_from_slice(&seed.to_be_bytes());
        }
        udps.push(udp);
    }
    let ends = (&source, &destination);
    let ports = (source_port, destination_port);
    let auto = tx.auto_label;
    let headers = &flowlabel::labelled(net_ns_id, headers, auto, ends, NEXT_HEADER_UDP, ports);
    // Before the neighbour is looked up: nobody is asked for the address of a
    // datagram that does not go out, and what waits for one has passed.
    let passes = udps.iter().all(|udp| {
        passes_out(&iface, || {
            headers.whole(
                &source,
                &last,
                NEXT_HEADER_UDP,
                hop_limit,
                traffic_class,
                udp,
            )
        })
    });
    if !passes {
        return Err(Udp6SendError::NotPermitted);
    }
    let destination_mac = if destination[0] == 0xff {
        [
            0x33,
            0x33,
            destination[12],
            destination[13],
            destination[14],
            destination[15],
        ]
    } else if let Some(mac) =
        crate::ipv6::ndp::neigh_lookup_in(net_ns_id, &iface_name, &neighbor_ip)
    {
        mac
    } else {
        for (i, udp) in udps.into_iter().enumerate() {
            let len = udp.len();
            let packet = PendingUdp6 {
                source,
                destination: last,
                hop_limit,
                traffic_class,
                udp,
                meta,
                mtu: path_mtu,
                may_fragment,
                headers: headers.clone(),
                priority: tx.priority,
                tstamp: tstamp.clone().filter(|_| i == 0),
                edt_ns: tx.edt_ns,
            };
            queue_pending6(
                net_ns_id,
                &iface_name,
                neighbor_ip,
                len,
                Pending6::Udp(Box::new(packet)),
            );
        }
        start_neighbor_resolution(net_ns_id, &iface_name, source, neighbor_ip);
        return Ok(payload.len());
    };

    let mut tstamp = tstamp.as_ref();
    for udp in &udps {
        emit_udp6(
            &iface,
            destination_mac,
            source,
            last,
            hop_limit,
            traffic_class,
            udp,
            meta,
            path_mtu,
            may_fragment,
            headers,
            tx.priority,
            tx.edt_ns,
            tstamp.take(),
        )?;
    }
    Ok(payload.len())
}

/// `ip6_flow_hdr`: write the traffic class and the flow label (`flowinfo`) into
/// a frame that `build_frame` just wrote with neither. The first 4 bytes of the
/// header are version(4) | traffic_class(8) | flow_label(20).
fn apply_flowinfo(frame: &mut [u8], flowinfo: u32) {
    let word = (6 << 28) | flowinfo;
    frame[ETH_HDR_LEN..ETH_HDR_LEN + 4].copy_from_slice(&word.to_be_bytes());
}

/// `__ip6_local_out` and `ip6_output`: whether the netfilter hooks let a
/// packet of this host leave through `iface`. They see it before IPsec
/// transforms it and before it is cut into fragments.
fn passes_out(iface: &crate::iface::NetIfaceSnapshot, packet: impl FnOnce() -> Vec<u8>) -> bool {
    !crate::netfilter::filter::meets_ipv6(iface.net_ns_id)
        || crate::netfilter::ipv6_passes(
            iface.net_ns_id,
            &crate::netfilter::HOOKS_OUT,
            "",
            &iface.name,
            &packet(),
        )
}

/// Whether the netfilter hooks let a UDP datagram from this host to itself
/// through, which the socket layer hands over without sending a packet on
/// `lo`: out of `lo`, and back in. `Err` when it does not get out.
#[allow(clippy::too_many_arguments)]
pub fn udp_passes_loopback(
    net_ns_id: u64,
    source: [u8; 16],
    destination: [u8; 16],
    source_port: u16,
    destination_port: u16,
    hop_limit: u8,
    traffic_class: u8,
    headers: &TxHeaders,
    payload: &[u8],
) -> Result<bool, Udp6SendError> {
    udp_copy_passes(
        net_ns_id,
        crate::iface::LOOPBACK_IFINDEX,
        source,
        destination,
        source_port,
        destination_port,
        hop_limit,
        traffic_class,
        headers,
        payload,
    )
}

/// [`udp_passes_loopback`] through the device `ifindex`: the copy of a
/// datagram to a group that comes back to this host (`ip6_finish_output2`).
#[allow(clippy::too_many_arguments)]
pub fn udp_copy_passes(
    net_ns_id: u64,
    ifindex: u32,
    source: [u8; 16],
    destination: [u8; 16],
    source_port: u16,
    destination_port: u16,
    hop_limit: u8,
    traffic_class: u8,
    headers: &TxHeaders,
    payload: &[u8],
) -> Result<bool, Udp6SendError> {
    if !crate::netfilter::filter::meets_ipv6(net_ns_id) {
        return Ok(true);
    }
    let udp = build_udp_segment(source, destination, source_port, destination_port, payload)?;
    let packet = headers.whole(
        &source,
        &destination,
        NEXT_HEADER_UDP,
        hop_limit,
        traffic_class,
        &udp,
    );
    let device = crate::iface::name_of_in(net_ns_id, ifindex);
    passes_loopback(net_ns_id, &device, &packet).ok_or(Udp6SendError::NotPermitted)
}

/// [`udp_passes_loopback`] for what a raw socket sends from `address` to
/// itself.
pub fn raw_passes_loopback(
    net_ns_id: u64,
    address: [u8; 16],
    next_header: u8,
    (hop_limit, traffic_class): (u8, u8),
    headers: &TxHeaders,
    body: &[u8],
) -> Result<bool, Icmp6SendError> {
    if !crate::netfilter::filter::meets_ipv6(net_ns_id) {
        return Ok(true);
    }
    if headers.len() + body.len() > usize::from(u16::MAX) {
        return Err(Icmp6SendError::MessageTooLong);
    }
    let packet = headers.whole(
        &address,
        &address,
        next_header,
        hop_limit,
        traffic_class,
        body,
    );
    passes_loopback(net_ns_id, "lo", &packet).ok_or(Icmp6SendError::NotPermitted)
}

/// Whether the netfilter hooks let a packet out of `device`, `None` when not,
/// and back in.
pub(crate) fn passes_loopback(net_ns_id: u64, device: &str, packet: &[u8]) -> Option<bool> {
    let passes = |points: &[crate::netfilter::HookPoint], iface_in: &str, iface_out: &str| {
        crate::netfilter::ipv6_passes(net_ns_id, points, iface_in, iface_out, packet)
    };
    passes(&crate::netfilter::HOOKS_OUT, "", device).then(|| passes(&HOOKS_IN, device, ""))
}

/// Send a UDP datagram that the netfilter hooks have let out ([`passes_out`]).
#[allow(clippy::too_many_arguments)]
fn emit_udp6(
    iface: &crate::iface::NetIfaceSnapshot,
    destination_mac: [u8; 6],
    source: [u8; 16],
    destination: [u8; 16],
    hop_limit: u8,
    traffic_class: u8,
    udp: &[u8],
    meta: crate::TxMeta,
    mtu: u32,
    may_fragment: bool,
    headers: &TxHeaders,
    priority: u32,
    edt_ns: u64,
    tstamp: Option<&crate::sock_tstamp::TxReq>,
) -> Result<(), Udp6SendError> {
    let packet = headers.packet(&destination, NEXT_HEADER_UDP, udp);
    let destination = packet.first_hop;
    let flowinfo = flowinfo(traffic_class, headers.flow_label);
    let (next_header, body) = packet.body();
    let udp = &*body;
    let info = crate::iface::TxSkbInfo {
        priority,
        rx_queue: None,
        edt_ns,
        ..Default::default()
    };
    if crate::xfrm::active()
        && crate::xfrm::output::local_out6(
            iface.net_ns_id,
            &source,
            &destination,
            next_header,
            hop_limit,
            flowinfo,
            udp,
            mtu,
        )
    {
        return Ok(());
    }
    mib::of(iface.net_ns_id, &iface.name).udp(Udp6::OutDatagrams);
    // `ip6_finish_output_gso_slowpath_drop`: the MTU is about the segments.
    if IPV6_HDR_LEN + udp.len() <= mtu as usize || meta.tso_mss.is_some() {
        return xmit_ipv6_tstamped(
            iface,
            Ipv6FrameSpec {
                src_mac: iface.mac,
                dst_mac: destination_mac,
                src_ip: source,
                dst_ip: destination,
                next_header,
                hop_limit,
                body: udp,
            },
            flowinfo,
            meta,
            info,
            tstamp,
        )
        .map_err(|_| Udp6SendError::DeviceFailure);
    }
    // What is cut, and the room for it behind the headers of every fragment.
    let mtu = mtu.saturating_sub(packet.unfragmentable_len() as u32);
    if !may_fragment || mtu as usize <= IPV6_HDR_LEN + 8 {
        return Err(Udp6SendError::MessageTooLong);
    }
    if is_discarded(iface) {
        return Ok(());
    }
    let macs = (iface.mac, destination_mac);
    let fields = (hop_limit, flowinfo);
    emit_udp6_fragments(iface, macs, source, fields, &packet, mtu, info, tstamp)
}

/// `ip6_fragment` and the way out for a datagram of [`emit_udp6`] that is longer than
/// `mtu`, which counts what is behind the headers that every fragment has. Out of line,
/// as what it holds is not needed below a datagram that is not cut.
#[allow(clippy::too_many_arguments)]
#[inline(never)]
fn emit_udp6_fragments(
    iface: &crate::iface::NetIfaceSnapshot,
    (src_mac, dst_mac): ([u8; 6], [u8; 6]),
    source: [u8; 16],
    (hop_limit, flowinfo): (u8, u32),
    packet: &crate::ipv6::tx_headers::Packet<'_>,
    mtu: u32,
    info: crate::iface::TxSkbInfo,
    mut tstamp: Option<&crate::sock_tstamp::TxReq>,
) -> Result<(), Udp6SendError> {
    let destination = packet.first_hop;
    let id = NEXT_FRAGMENT_ID.fetch_add(1, Ordering::Relaxed);
    let fragments = fragment6(NEXT_HEADER_UDP, &packet.payload, mtu, id)
        .ok_or(Udp6SendError::MessageTooLong)?;
    let counters = mib::of(iface.net_ns_id, &iface.name);
    counters.fragmented(fragments.len());
    for fragment in fragments {
        let mut frame = Vec::new();
        let (next_header, body) = packet.fragment(fragment);
        counters.sent(IPV6_HDR_LEN + body.len(), destination[0] == 0xff, false);
        build_frame(
            &mut frame,
            Ipv6FrameSpec {
                src_mac,
                dst_mac,
                src_ip: source,
                dst_ip: destination,
                next_header,
                hop_limit,
                body: &body,
            },
        );
        apply_flowinfo(&mut frame, flowinfo);
        crate::sock_tstamp::xmit_tstamped(
            iface,
            &frame,
            crate::TxMeta::plain(),
            info,
            tstamp.take(),
        )
        .map_err(|_| Udp6SendError::DeviceFailure)?;
    }
    Ok(())
}

/// `ip6_fragment`: `payload`, of protocol `next_header`, in pieces that fit
/// `mtu`, each behind its Fragment header. `None` if none fits.
fn fragment6(next_header: u8, payload: &[u8], mtu: u32, id: u32) -> Option<Vec<Vec<u8>>> {
    let chunk_len = ((mtu as usize).checked_sub(IPV6_HDR_LEN + 8)? / 8) * 8;
    if chunk_len == 0 {
        return None;
    }
    let mut fragments = Vec::new();
    let mut offset = 0usize;
    while offset < payload.len() {
        let end = (offset + chunk_len).min(payload.len());
        let more = end < payload.len();
        let mut fragment = Vec::with_capacity(8 + end - offset);
        fragment.push(next_header);
        fragment.push(0);
        let offset_flags = ((offset / 8) as u16) << 3 | u16::from(more);
        fragment.extend_from_slice(&offset_flags.to_be_bytes());
        fragment.extend_from_slice(&id.to_be_bytes());
        fragment.extend_from_slice(&payload[offset..end]);
        fragments.push(fragment);
        offset = end;
    }
    Some(fragments)
}

#[doc(hidden)]
pub fn __fragment_udp6_for_test(udp: &[u8], mtu: u32, id: u32) -> Option<Vec<Vec<u8>>> {
    fragment6(NEXT_HEADER_UDP, udp, mtu, id)
}

/// Ask for the link-layer address of `target` unless that is under way:
/// `__neigh_event_send`. The timer repeats the solicitation.
pub(crate) fn start_neighbor_resolution(
    net_ns_id: u64,
    iface_name: &str,
    source: [u8; 16],
    target: [u8; 16],
) {
    // `ndisc_solicit`: an optimistic address is no source of a solicitation, which
    // tells of our hardware address (RFC 4429 §3.2).
    let source = if crate::ipv6::addrs::is_optimistic(net_ns_id, iface_name, &source) {
        crate::ipv6::addrs::link_local_of(net_ns_id, iface_name)
    } else {
        Some(source)
    };
    match ndp::begin_resolution(net_ns_id, iface_name, target) {
        // The solicitation itself goes out through the ICMPv6 transmit
        // surface (same frame as before: solicited-node multicast dst,
        // hop limit 255, Source LL Address option).
        ndp::Resolution::Started => {
            if let Some(source) = source {
                let _ = send_ns_in(net_ns_id, iface_name, source, target);
            }
        }
        // It answered since the caller looked: send what was queued.
        ndp::Resolution::Known(mac) => neighbor_resolved(net_ns_id, iface_name, target, mac),
        ndp::Resolution::UnderWay => {}
    }
}

/// `ndisc_solicit`: send the solicitation a neighbour is due, to its known
/// address or to its solicited-node group.
pub(crate) fn send_neigh_probe(probe: &ndp::NeighProbe) {
    let Some(source) =
        crate::ipv6::addrs::pick_source_in(probe.net_ns_id, &probe.iface, &probe.target)
    else {
        return;
    };
    let Some(mac) = probe.mac else {
        let _ = send_ns_in(probe.net_ns_id, &probe.iface, source, probe.target);
        return;
    };
    if let Some(iface) = crate::iface::lookup_in(probe.net_ns_id, &probe.iface) {
        let body = ndp::build_ns(probe.target, iface.mac);
        let _ = emit_icmp6_frame(
            &iface,
            mac,
            source,
            probe.target,
            ICMPV6_ND_HOP_LIMIT,
            &body,
        );
    }
}

/// `ndisc_send_ns` from `addrconf_dad_work`: ask the link whether another node
/// has the tentative address.
pub(crate) fn send_dad_probe(probe: &crate::ipv6::addrs::DadProbe) {
    let body = if probe.nonce == [0; 6] {
        ndp::build_dad_ns(probe.target)
    } else {
        ndp::build_dad_ns_nonce(probe.target, probe.nonce)
    };
    let _ = send_icmp6_in(
        probe.net_ns_id,
        &probe.iface,
        [0; 16],
        crate::ipv6::addrs::solicited_node_multicast(&probe.target),
        &body,
        ICMPV6_ND_HOP_LIMIT,
    );
}

/// `ndisc_send_rs`: ask the routers on `iface` for their advertisement, from the
/// link-local address `source`.
pub(crate) fn send_router_solicitation(net_ns_id: u64, iface: &str, source: [u8; 16]) {
    let Some(dev) = crate::iface::lookup_in(net_ns_id, iface) else {
        return;
    };
    let mut all_routers = crate::ipv6::addrs::ALL_NODES_MULTICAST;
    all_routers[15] = 2;
    let body = ndp::build_rs(dev.mac);
    let _ = send_icmp6_in(
        net_ns_id,
        iface,
        source,
        all_routers,
        &body,
        ICMPV6_ND_HOP_LIMIT,
    );
}

/// Build an ICMPv6 Echo Request, set the checksum, return the body.
pub fn build_echo_request(
    src_ip: [u8; 16],
    dst_ip: [u8; 16],
    id: u16,
    seq: u16,
    payload: &[u8],
) -> Vec<u8> {
    let mut body = icmp6_sock::build_echo_request(id, seq, payload);
    let cks = pseudo_checksum(src_ip, dst_ip, NEXT_HEADER_ICMPV6, &body);
    body[2] = (cks >> 8) as u8;
    body[3] = (cks & 0xFF) as u8;
    body
}

/// Build a Neighbor Solicitation ready to send (sets the checksum).
pub fn build_ns_packet(
    src_ip: [u8; 16],
    dst_ip: [u8; 16],
    target: [u8; 16],
    src_mac: [u8; 6],
) -> Vec<u8> {
    let mut body = ndp::build_ns(target, src_mac);
    let cks = pseudo_checksum(src_ip, dst_ip, NEXT_HEADER_ICMPV6, &body);
    body[2] = (cks >> 8) as u8;
    body[3] = (cks & 0xFF) as u8;
    body
}

/// Build a DAD-style Neighbor Solicitation (unspecified source, no
/// source LL Address option).
pub fn build_dad_ns_packet(target: [u8; 16]) -> Vec<u8> {
    // RFC 4862 §5.4.2: source = unspecified `::`.
    let src_ip = [0u8; 16];
    let dst_ip = crate::ipv6::addrs::solicited_node_multicast(&target);
    let mut body = ndp::build_dad_ns(target);
    let cks = pseudo_checksum(src_ip, dst_ip, NEXT_HEADER_ICMPV6, &body);
    body[2] = (cks >> 8) as u8;
    body[3] = (cks & 0xFF) as u8;
    body
}

// ── ICMPv6 transmit surface (#1536) ─────────────────────────────────
//
// The stack side of the virtio-net gap-13 remainder: until this lane,
// nothing could originate an ICMPv6 packet on an interface — the
// solicited NS→NA reply body and the Echo Reply body were both built
// and dropped in `handle_icmp6`. The entry point is `send_icmp6_in`;
// the typed wrappers below cover the messages the stack originates
// itself (Echo Request, Neighbor Solicitation, solicited +
// unsolicited Neighbor Advertisement, RFC 4443 errors).
//
// References (public-only):
// - RFC 4443 — ICMPv6. §2.2 (reply source determination), §2.3
//   (pseudo-header checksum), §2.4(c) (error truncation to the
//   minimum IPv6 MTU) + (e) (when an error must NOT be originated)
//   + (f) (error rate limiting — the token bucket in
//   `icmp6_error_rate_limiter`, applied by `send_icmp6_error_in`),
//   §3 (error formats), §4 (echo).
//   <https://datatracker.ietf.org/doc/html/rfc4443>
// - RFC 4861 — Neighbor Discovery. §7.2.2 (sending NS), §7.2.4
//   (solicited NA), §7.2.6 (unsolicited NA).
//   <https://datatracker.ietf.org/doc/html/rfc4861>
// - RFC 8200 — IPv6. §3 (header), §8.1 (pseudo-header checksum).
//   <https://datatracker.ietf.org/doc/html/rfc8200>

/// Hop limit for originated ND messages (NS / NA). RFC 4861 §7.1.1,
/// §7.1.2: receivers MUST discard ND messages with hop limit != 255.
pub const ICMPV6_ND_HOP_LIMIT: u8 = 255;

/// Errors from the ICMPv6 transmit path.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Icmp6SendError {
    /// A netfilter rule dropped the packet on its way out (-EPERM).
    NotPermitted,
    /// No usable source address on the interface.
    NoSourceAddress,
    /// Unicast destination has no neighbor-cache entry: the packet was
    /// queued and resolution started (RFC 4861 §7.2.2); it is not on
    /// the wire yet. It is emitted when the NA arrives
    /// ([`neighbor_resolved`]).
    NeighborPending,
    /// Interface (or its namespace) does not exist.
    NetworkUnreachable,
    /// The body is shorter than the 4-byte ICMPv6 header or longer than a
    /// packet can be, or it exceeds the path MTU and is not to be
    /// fragmented.
    MessageTooLong,
    /// The device refused the frame.
    DeviceFailure,
    /// RFC 4443 §2.4(e): an error message must not be originated for
    /// this invoking packet. Nothing was queued or sent.
    ErrorSuppressed,
    /// RFC 4443 §2.4(f): the originated-error rate limit was
    /// exhausted. Nothing was queued or sent; the caller may retry
    /// after the bucket refills.
    RateLimited,
}

/// Whether the message `body` of the kernel is given a flow label: neighbour discovery
/// (`ip6_nd_hdr`) and what is about groups (`ip6_mc_hdr`) have none.
fn kernel_label(body: &[u8]) -> flowlabel::Auto {
    match body.first() {
        Some(ICMPV6_ROUTER_SOLICITATION..=ICMPV6_REDIRECT | 130..=132 | 143) => {
            flowlabel::Auto::Never
        }
        _ => flowlabel::Auto::Host,
    }
}

/// Emit one ICMPv6 message on an already-resolved interface: make it
/// ([`icmp6_out`]) and hand its frames to the device ([`xmit_icmp6`]).
fn emit_icmp6_frame(
    iface: &crate::iface::NetIfaceSnapshot,
    dst_mac: [u8; 6],
    src_ip: [u8; 16],
    dst_ip: [u8; 16],
    hop_limit: u8,
    body: &[u8],
) -> Result<(), Icmp6SendError> {
    let headers = flowlabel::labelled(
        iface.net_ns_id,
        &TxHeaders::default(),
        kernel_label(body),
        (&src_ip, &dst_ip),
        NEXT_HEADER_ICMPV6,
        (0, 0),
    );
    let fields = (hop_limit, 0);
    let body = icmp6_out(iface, src_ip, dst_ip, fields, &headers, None, body)?;
    xmit_icmp6(
        iface,
        dst_mac,
        src_ip,
        dst_ip,
        fields,
        &headers,
        NEXT_HEADER_ICMPV6,
        &body,
        MtuBy::default(),
        0,
        None,
    )
}

/// A message that may leave through `iface`: one of `protocol` from a raw socket as it is, and
/// without that an ICMPv6 one with its pseudo-header checksum (bytes 2..4 are zeroed first, so a
/// body whose checksum a builder already filled is re-stamped, not double-counted). It is let
/// out by the netfilter hooks, which see it whole.
fn icmp6_out(
    iface: &crate::iface::NetIfaceSnapshot,
    src_ip: [u8; 16],
    dst_ip: [u8; 16],
    (hop_limit, traffic_class): (u8, u8),
    headers: &TxHeaders,
    protocol: Option<u8>,
    body: &[u8],
) -> Result<Vec<u8>, Icmp6SendError> {
    let stamps = protocol.is_none();
    let protocol = protocol.unwrap_or(NEXT_HEADER_ICMPV6);
    if (stamps && body.len() < ICMPV6_HDR_LEN) || headers.len() + body.len() > usize::from(u16::MAX)
    {
        return Err(Icmp6SendError::MessageTooLong);
    }
    let mut body = body.to_vec();
    if stamps {
        // RFC 4443 §2.3 / RFC 8200 §8.1: the checksum covers the ICMPv6
        // message plus the IPv6 pseudo-header (next header 58), with the
        // checksum field zeroed while computing.
        body[2] = 0;
        body[3] = 0;
        let cks = pseudo_checksum(src_ip, dst_ip, NEXT_HEADER_ICMPV6, &body);
        body[2] = (cks >> 8) as u8;
        body[3] = (cks & 0xFF) as u8;
    }
    let passes = passes_out(iface, || {
        headers.whole(&src_ip, &dst_ip, protocol, hop_limit, traffic_class, &body)
    });
    if !passes {
        return Err(Icmp6SendError::NotPermitted);
    }
    Ok(body)
}

/// Send what [`icmp6_out`] made, in fragments if it exceeds the MTU
/// (`ip6_finish_output`), which `mtu_by` says, with `skb->priority`,
/// a hop limit and a traffic class. The first of them has the request `tstamp`.
#[allow(clippy::too_many_arguments)]
fn xmit_icmp6(
    iface: &crate::iface::NetIfaceSnapshot,
    dst_mac: [u8; 6],
    src_ip: [u8; 16],
    dst_ip: [u8; 16],
    (hop_limit, traffic_class): (u8, u8),
    headers: &TxHeaders,
    protocol: u8,
    body: &[u8],
    mtu_by: MtuBy,
    priority: u32,
    mut tstamp: Option<&crate::sock_tstamp::TxReq>,
) -> Result<(), Icmp6SendError> {
    let packet = headers.packet(&dst_ip, protocol, body);
    let destination = packet.first_hop;
    let flowinfo = flowinfo(traffic_class, headers.flow_label);
    let (next_header, whole) = packet.body();
    let mtu = mtu_by.of(iface, &src_ip, &destination);
    if crate::xfrm::active()
        && crate::xfrm::output::local_out6(
            iface.net_ns_id,
            &src_ip,
            &destination,
            next_header,
            hop_limit,
            flowinfo,
            &whole,
            mtu,
        )
    {
        return Ok(());
    }
    let counters = mib::of(iface.net_ns_id, &iface.name);
    if protocol == NEXT_HEADER_ICMPV6 {
        counters.icmp_message(body.first().copied().unwrap_or(0), true);
    }
    let info = crate::iface::TxSkbInfo {
        priority,
        rx_queue: None,
        edt_ns: 0,
        ..Default::default()
    };
    let mut send = |next_header, body: &[u8]| {
        let spec = Ipv6FrameSpec {
            src_mac: iface.mac,
            dst_mac,
            src_ip,
            dst_ip: destination,
            next_header,
            hop_limit,
            body,
        };
        let plain = crate::TxMeta::plain();
        xmit_ipv6_tstamped(iface, spec, flowinfo, plain, info, tstamp.take())
            .map_err(|_| Icmp6SendError::DeviceFailure)
    };
    if IPV6_HDR_LEN + whole.len() <= mtu as usize {
        return send(next_header, &whole);
    }
    // What is cut, and the room for it behind the headers of every fragment.
    let body = &*packet.payload;
    let mtu = mtu.saturating_sub(packet.unfragmentable_len() as u32);
    let mut send = |_fragment_header, fragment: &[u8]| {
        let (next_header, body) = packet.fragment(fragment.to_vec());
        send(next_header, &body)
    };
    let id = NEXT_FRAGMENT_ID.fetch_add(1, Ordering::Relaxed);
    let fragments = fragment6(protocol, body, mtu, id).ok_or(Icmp6SendError::MessageTooLong)?;
    counters.fragmented(fragments.len());
    for fragment in fragments {
        send(NEXT_HEADER_FRAGMENT, &fragment)?;
    }
    Ok(())
}

/// What a socket wants for its ICMPv6 messages (`IPV6_MTU_DISCOVER`,
/// `IPV6_DONTFRAG`; `ip6_setup_cork`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Icmp6TxOpts {
    /// That of a raw socket, whose messages leave as they are: the socket has put the
    /// checksum in. `None` is ICMPv6, whose checksum is put in here.
    pub protocol: Option<u8>,
    /// Refuse a message that exceeds the MTU instead of sending fragments.
    pub dontfrag: bool,
    /// The MTU is the device's, whatever the path is known to carry
    /// (`IPV6_PMTUDISC_PROBE` and above).
    pub device_mtu: bool,
    /// The mark, the user and the traffic class, by which the rules route it.
    pub by: crate::route::RouteBy,
    /// The neighbour that the route leads to, where the sender has looked it up;
    /// else it is looked up for the device.
    pub nexthop: Option<[u8; 16]>,
    /// `IPV6_MTU`: the longest packet that the socket sends, 0 for any.
    pub frag_size: u32,
    /// Whether a message whose headers name no flow label is given one.
    pub auto_label: flowlabel::Auto,
}

impl Icmp6TxOpts {
    /// What the options IPV6_DONTFRAG, IPV6_MTU_DISCOVER and IPV6_MTU of a socket mean
    /// for a message that is routed by `by`.
    #[must_use]
    pub fn of_socket(
        dontfrag: bool,
        pmtudisc: u32,
        frag_size: Option<u32>,
        by: crate::route::RouteBy,
        nexthop: Option<[u8; 16]>,
        auto_label: flowlabel::Auto,
    ) -> Self {
        Self {
            protocol: None,
            auto_label,
            // `ip6_sk_ignore_df`: IPV6_PMTUDISC_DO, PROBE and INTERFACE keep a message
            // whole.
            dontfrag: dontfrag || matches!(pmtudisc, 2..=4),
            // PROBE, INTERFACE and OMIT.
            device_mtu: pmtudisc >= 3,
            by,
            nexthop,
            frag_size: frag_size.unwrap_or(0),
        }
    }

    fn mtu(&self) -> MtuBy {
        MtuBy {
            by: self.by,
            device: self.device_mtu,
            frag_size: self.frag_size,
        }
    }
}

/// By what the MTU for a message is found (`ip6_setup_cork`).
#[derive(Clone, Copy, Debug, Default)]
struct MtuBy {
    /// By what the message is routed.
    by: crate::route::RouteBy,
    /// [`Icmp6TxOpts::device_mtu`].
    device: bool,
    frag_size: u32,
}

impl MtuBy {
    /// For a message from `source` to `destination` out of `iface`.
    fn of(
        self,
        iface: &crate::iface::NetIfaceSnapshot,
        source: &[u8; 16],
        destination: &[u8; 16],
    ) -> u32 {
        let mtu = if self.device {
            iface.mtu
        } else {
            let flow = crate::ipv6::route::Flow6 {
                by: self.by,
                src: *source,
                proto: NEXT_HEADER_ICMPV6,
                ..Default::default()
            };
            let (ns, dev) = (iface.net_ns_id, &iface.name);
            let route = crate::ipv6::route::packet_metrics_in(ns, destination, dev, &flow);
            path_mtu_by(iface, destination, &route)
        };
        match self.frag_size {
            0 => mtu,
            own => mtu.min(own),
        }
    }
}

/// `dst_mtu` of a route to `destination` out of `iface` that says `route`
/// (`ip6_dst_mtu_maybe_forward`): what a Packet Too Big said, else that of the route, else
/// that of the device.
fn path_mtu_by(
    iface: &crate::iface::NetIfaceSnapshot,
    destination: &[u8; 16],
    route: &crate::route::metrics::PacketMetrics,
) -> u32 {
    /// `IP6_MAX_MTU`.
    const MOST: u32 = 0xFFFF + IPV6_HDR_LEN as u32;
    let device = crate::ipv6::conf::mtu(iface);
    // `rt6_exceptions_update_pmtu`: at most that of the device.
    let learned = learned_path_mtu(iface.net_ns_id, destination).map(|mtu| mtu.min(device));
    learned.or(route.mtu()).unwrap_or(device).min(MOST)
}

/// Originate one ICMPv6 message on `iface_name`: resolve the
/// link-layer destination (RFC 2464 §7 multicast mapping for
/// ff00::/8, neighbor-cache lookup otherwise), build the frame, and
/// transmit it through the interface's device path. A unicast
/// destination with no cache entry queues the complete message and
/// starts neighbor resolution (RFC 4861 §7.2.2); the caller gets
/// `NeighborPending` and the message is emitted when the NA arrives.
/// The neighbor is the router towards a destination that is not on the
/// link. A message that exceeds the path MTU goes out in fragments.
/// `body` carries a zero checksum field — it is stamped here. What the
/// netfilter hooks drop is `NotPermitted`, and then nobody is solicited.
pub fn send_icmp6(
    iface_name: &str,
    src_ip: [u8; 16],
    dst_ip: [u8; 16],
    body: &[u8],
    hop_limit: u8,
) -> Result<(), Icmp6SendError> {
    let net_ns_id = crate::iface::lookup(iface_name)
        .map(|entry| entry.net_ns_id)
        .unwrap_or(0);
    send_icmp6_in(net_ns_id, iface_name, src_ip, dst_ip, body, hop_limit)
}

pub fn send_icmp6_in(
    net_ns_id: u64,
    iface_name: &str,
    src_ip: [u8; 16],
    dst_ip: [u8; 16],
    body: &[u8],
    hop_limit: u8,
) -> Result<(), Icmp6SendError> {
    send_icmp6_prio_in(
        net_ns_id,
        iface_name,
        src_ip,
        dst_ip,
        body,
        hop_limit,
        0,
        Icmp6TxOpts {
            auto_label: kernel_label(body),
            ..Icmp6TxOpts::default()
        },
    )
}

/// The neighbour that the ICMPv6 message `body` for `destination` goes to on
/// `iface_name`: its first hop. Neighbour discovery stays on the link; an error
/// goes the way of the packet it quotes (`icmp6_send` → `fl6.mp_hash`).
fn icmp6_neighbor(
    net_ns_id: u64,
    iface_name: &str,
    source: [u8; 16],
    destination: &[u8; 16],
    body: &[u8],
    tx: &Icmp6TxOpts,
) -> [u8; 16] {
    if let Some(nexthop) = tx.nexthop {
        return nexthop;
    }
    let icmp: &[u8] = match tx.protocol {
        Some(NEXT_HEADER_ICMPV6) | None => body,
        Some(_) => &[],
    };
    let discovery = icmp
        .first()
        .is_some_and(|typ| (ICMPV6_ROUTER_SOLICITATION..=ICMPV6_REDIRECT).contains(typ));
    if discovery {
        return *destination;
    }
    let quoted = icmp
        .get(8..)
        .filter(|quoted| quoted.len() >= IPV6_HDR_LEN && matches!(icmp[0], 1..=4));
    let flow = crate::ipv6::route::Flow6 {
        by: tx.by,
        src: source,
        proto: tx.protocol.unwrap_or(NEXT_HEADER_ICMPV6),
        packet: quoted,
        ..Default::default()
    };
    match crate::ipv6::route::lookup_flow_in(net_ns_id, destination, Some(iface_name), &flow) {
        crate::ipv6::route::NextHop::Gateway { iface, gateway } if iface == iface_name => gateway,
        _ => *destination,
    }
}

/// [`send_icmp6_in`] with `skb->priority` (a ping socket's
/// `ipc6.sockc.priority`: `sk_priority` or the `SO_PRIORITY` cmsg) and what
/// else the socket wants.
#[allow(clippy::too_many_arguments)]
pub fn send_icmp6_prio_in(
    net_ns_id: u64,
    iface_name: &str,
    src_ip: [u8; 16],
    dst_ip: [u8; 16],
    body: &[u8],
    hop_limit: u8,
    priority: u32,
    tx: Icmp6TxOpts,
) -> Result<(), Icmp6SendError> {
    send_icmp6_headers_in(
        net_ns_id,
        iface_name,
        src_ip,
        dst_ip,
        body,
        hop_limit,
        priority,
        tx,
        &TxHeaders::default(),
        None,
    )
}

/// [`send_icmp6_prio_in`] with the flow label and the extension headers `headers`.
/// The traffic class is that by which the message is routed (`tx.by`). `tstamp` is the
/// message's `SO_TIMESTAMPING` request.
#[allow(clippy::too_many_arguments)]
pub fn send_icmp6_headers_in(
    net_ns_id: u64,
    iface_name: &str,
    src_ip: [u8; 16],
    dst_ip: [u8; 16],
    body: &[u8],
    hop_limit: u8,
    priority: u32,
    tx: Icmp6TxOpts,
    headers: &TxHeaders,
    tstamp: Option<crate::sock_tstamp::TxReq>,
) -> Result<(), Icmp6SendError> {
    let iface =
        crate::iface::lookup_in(net_ns_id, iface_name).ok_or(Icmp6SendError::NetworkUnreachable)?;
    let first_hop = headers.first_hop(&dst_ip);
    if tx.dontfrag
        && IPV6_HDR_LEN + headers.len() + body.len()
            > tx.mtu().of(&iface, &src_ip, &first_hop) as usize
    {
        return Err(Icmp6SendError::MessageTooLong);
    }
    let neighbor = icmp6_neighbor(net_ns_id, iface_name, src_ip, &first_hop, body, &tx);
    let fields = (hop_limit, tx.by.tos);
    let protocol = tx.protocol.unwrap_or(NEXT_HEADER_ICMPV6);
    let (ends, auto) = ((&src_ip, &first_hop), tx.auto_label);
    let headers = &flowlabel::labelled(net_ns_id, headers, auto, ends, protocol, (0, 0));
    // Before the neighbour is looked up, as in `send_udp_tstamped`.
    let body = icmp6_out(&iface, src_ip, dst_ip, fields, headers, tx.protocol, body)?;
    let dst_mac = if first_hop[0] == 0xff {
        // RFC 2464 §7: multicast IPv6 → 33:33:<low 32 bits>.
        [
            0x33,
            0x33,
            first_hop[12],
            first_hop[13],
            first_hop[14],
            first_hop[15],
        ]
    } else if let Some(mac) = crate::ipv6::ndp::neigh_lookup_in(net_ns_id, iface_name, &neighbor) {
        mac
    } else {
        // No cache entry: queue the message and solicit the neighbor
        // (as `send_udp` does).
        let len = body.len();
        let packet = PendingIcmp6 {
            source: src_ip,
            destination: dst_ip,
            hop_limit,
            traffic_class: tx.by.tos,
            headers: headers.clone(),
            protocol,
            body,
            mtu: tx.mtu(),
            priority,
            tstamp,
        };
        let packet = Pending6::Icmp(Box::new(packet));
        queue_pending6(net_ns_id, iface_name, neighbor, len, packet);
        start_neighbor_resolution(net_ns_id, iface_name, src_ip, neighbor);
        return Err(Icmp6SendError::NeighborPending);
    };
    xmit_icmp6(
        &iface,
        dst_mac,
        src_ip,
        dst_ip,
        fields,
        headers,
        protocol,
        &body,
        tx.mtu(),
        priority,
        tstamp.as_ref(),
    )
}

/// Originate an ICMPv6 Echo Request (RFC 4443 §4.1) to `dst` from the
/// interface's scope-matched source address. Returns the payload
/// length on success, mirroring `send_udp`. A cold neighbor cache
/// queues the request and returns `NeighborPending`.
pub fn send_echo_request(
    iface_name: &str,
    dst: [u8; 16],
    id: u16,
    seq: u16,
    payload: &[u8],
) -> Result<usize, Icmp6SendError> {
    let net_ns_id = crate::iface::lookup(iface_name)
        .map(|entry| entry.net_ns_id)
        .unwrap_or(0);
    send_echo_request_in(net_ns_id, iface_name, dst, id, seq, payload)
}

pub fn send_echo_request_in(
    net_ns_id: u64,
    iface_name: &str,
    dst: [u8; 16],
    id: u16,
    seq: u16,
    payload: &[u8],
) -> Result<usize, Icmp6SendError> {
    let source = crate::ipv6::addrs::source_for(net_ns_id, iface_name, &dst)
        .ok_or(Icmp6SendError::NoSourceAddress)?;
    let body = icmp6_sock::build_echo_request(id, seq, payload);
    send_icmp6_in(
        net_ns_id,
        iface_name,
        source,
        dst,
        &body,
        icmp6_hop_limit(net_ns_id, iface_name, &source, &dst),
    )?;
    Ok(payload.len())
}

/// Originate a Neighbor Solicitation for `target` from `src_ip`
/// (RFC 4861 §7.2.2): destination is the target's solicited-node
/// multicast, hop limit 255, Source LL Address option = iface MAC.
pub fn send_ns(iface_name: &str, src_ip: [u8; 16], target: [u8; 16]) -> Result<(), Icmp6SendError> {
    let net_ns_id = crate::iface::lookup(iface_name)
        .map(|entry| entry.net_ns_id)
        .unwrap_or(0);
    send_ns_in(net_ns_id, iface_name, src_ip, target)
}

pub fn send_ns_in(
    net_ns_id: u64,
    iface_name: &str,
    src_ip: [u8; 16],
    target: [u8; 16],
) -> Result<(), Icmp6SendError> {
    let mac =
        crate::iface::mac_in(net_ns_id, iface_name).ok_or(Icmp6SendError::NetworkUnreachable)?;
    let dst_ip = crate::ipv6::addrs::solicited_node_multicast(&target);
    let body = build_ns_packet(src_ip, dst_ip, target, mac);
    send_icmp6_in(
        net_ns_id,
        iface_name,
        src_ip,
        dst_ip,
        &body,
        ICMPV6_ND_HOP_LIMIT,
    )
}

/// Originate one unsolicited Neighbor Advertisement for `target` on
/// `iface_name` (RFC 4861 §7.2.6): Solicited clear, Override set,
/// Target LL Address option = iface MAC, IPv6 source = `target`,
/// destination ff02::1 (all-nodes), hop limit 255. This is the emit
/// surface the virtio-net gap-13 remainder (#1536) was missing: the
/// driver announce path calls [`send_unsolicited_na`] (below)
/// alongside the existing IPv4 gratuitous ARP.
pub fn send_unsolicited_na_for(iface_name: &str, target: [u8; 16]) -> Result<(), Icmp6SendError> {
    let net_ns_id = crate::iface::lookup(iface_name)
        .map(|entry| entry.net_ns_id)
        .unwrap_or(0);
    send_unsolicited_na_for_in(net_ns_id, iface_name, target)
}

pub fn send_unsolicited_na_for_in(
    net_ns_id: u64,
    iface_name: &str,
    target: [u8; 16],
) -> Result<(), Icmp6SendError> {
    let mac =
        crate::iface::mac_in(net_ns_id, iface_name).ok_or(Icmp6SendError::NetworkUnreachable)?;
    let body = ndp::own_unsolicited_na(net_ns_id, iface_name, target, mac);
    send_icmp6_in(
        net_ns_id,
        iface_name,
        target,
        crate::ipv6::addrs::ALL_NODES_MULTICAST,
        &body,
        ICMPV6_ND_HOP_LIMIT,
    )
}

/// Originate one unsolicited Neighbor Advertisement per usable address
/// on `iface_name` (Linux analog: `netdev_notify_peers` →
/// `ndisc_notify`). Returns the number of advertisements emitted.
/// Only Preferred/Deprecated addresses are announced — a Tentative
/// address is still owned by DAD and must not be advertised.
///
/// NOTE (RFC 4861 §7.2.6 SHOULD): a node with several addresses
/// SHOULD introduce a small delay between the advertisements to
/// reduce the probability of loss from congestion. This call emits
/// synchronously, one per address, with no pacing — callers that
/// need pacing should drive [`send_unsolicited_na_for`] per address
/// from a timer instead.
pub fn send_unsolicited_na(iface_name: &str) -> usize {
    let net_ns_id = crate::iface::lookup(iface_name)
        .map(|entry| entry.net_ns_id)
        .unwrap_or(0);
    send_unsolicited_na_in(net_ns_id, iface_name)
}

pub fn send_unsolicited_na_in(net_ns_id: u64, iface_name: &str) -> usize {
    use crate::ipv6::addrs::AddrState;
    let mut sent = 0usize;
    for entry in crate::ipv6::addrs::list_iface_in(net_ns_id, iface_name) {
        let in_use = matches!(entry.state, AddrState::Preferred | AddrState::Deprecated)
            || crate::ipv6::addrs::is_optimistic(net_ns_id, iface_name, &entry.addr);
        if !in_use {
            continue;
        }
        if send_unsolicited_na_for_in(net_ns_id, iface_name, entry.addr).is_ok() {
            sent += 1;
        }
    }
    sent
}

/// Which ICMPv6 error message to originate (RFC 4443 §3).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Icmp6ErrorKind {
    /// Type 1. Code: 0 no route, 1 administratively prohibited,
    /// 2 beyond scope of source, 3 address unreachable, 4 port
    /// unreachable, 5 source failed ingress/egress policy, 6 reject
    /// route. (RFC 4443 §3.1; there is no code 7.)
    DestinationUnreachable(u8),
    /// Type 2, code 0. Carries the MTU of the next-hop link
    /// (RFC 4443 §3.2).
    PacketTooBig(u32),
    /// Type 3. Code: 0 hop limit exceeded in transit, 1 fragment
    /// reassembly time exceeded (RFC 4443 §3.3).
    TimeExceeded(u8),
    /// Type 4. (Code, Pointer): 0 erroneous header field,
    /// 1 unrecognized Next Header, 2 unrecognized IPv6 option;
    /// Pointer is the octet offset of the problem within the
    /// invoking packet (RFC 4443 §3.4).
    ParameterProblem(u8, u32),
}

impl Icmp6ErrorKind {
    fn body(self, invoking: &[u8]) -> Vec<u8> {
        match self {
            Icmp6ErrorKind::DestinationUnreachable(code) => {
                crate::pkt_ipv6::destination_unreachable(code, invoking)
            }
            Icmp6ErrorKind::PacketTooBig(mtu) => crate::pkt_ipv6::packet_too_big(mtu, invoking),
            Icmp6ErrorKind::TimeExceeded(code) => crate::pkt_ipv6::time_exceeded(code, invoking),
            Icmp6ErrorKind::ParameterProblem(code, pointer) => {
                crate::pkt_ipv6::parameter_problem(code, pointer, invoking)
            }
        }
    }

    /// The two §2.4(e.3) exceptions that MAY answer a
    /// multicast-destined packet: Packet Too Big, and Parameter
    /// Problem code 2.
    fn allows_multicast_dst(self) -> bool {
        matches!(
            self,
            Icmp6ErrorKind::PacketTooBig(_) | Icmp6ErrorKind::ParameterProblem(2, _)
        )
    }
}

/// Whether an error message of `kind` may be originated for
/// `invoking` (RFC 4443 §2.4(e)). `invoking` is the offending packet
/// starting at its IPv6 header; shorter than a header, or with a
/// non-identifying source, fails closed (no error is sent).
fn error_may_originate(kind: Icmp6ErrorKind, invoking: &[u8]) -> bool {
    if invoking.len() < IPV6_HDR_LEN {
        return false;
    }
    let src: [u8; 16] = invoking[8..24].try_into().unwrap();
    let dst: [u8; 16] = invoking[24..40].try_into().unwrap();
    // (e.6) The source must uniquely identify a single node: not
    // the Unspecified Address, not a multicast address.
    if src == [0; 16] || src[0] == 0xff {
        return false;
    }
    // (e.3) No error for a multicast-destined packet, except Packet
    // Too Big and Parameter Problem code 2.
    if dst[0] == 0xff && !kind.allows_multicast_dst() {
        return false;
    }
    // (e.1)/(e.2) No error in response to an ICMPv6 error message or
    // a Redirect. Walk the extension chain to the L4 header; an
    // unidentifiable L4 is not provably either, so it does not
    // suppress on this ground.
    let nh = invoking[6];
    if let Some(l4) = skip_extension_headers(nh, &invoking[IPV6_HDR_LEN..]) {
        if l4.proto == NEXT_HEADER_ICMPV6 {
            let off = IPV6_HDR_LEN + l4.offset;
            if off < invoking.len() {
                let typ = invoking[off];
                if typ < 128 || typ == ICMPV6_REDIRECT {
                    return false;
                }
            }
        }
    }
    true
}

// ── ICMPv6 originated-error rate limiting (RFC 4443 §2.4(f)) ────────
//
// §2.4(f) REQUIRES an IPv6 node to limit the rate of ICMPv6 error
// messages it originates, "in order to limit the bandwidth and
// forwarding costs incurred by originating ICMPv6 error messages",
// and the §2.4(e)/(f) restrictions take precedence over any
// requirement elsewhere to originate an error. The recommended method
// is a token bucket: up to B error messages in a burst, refilling at
// an average rate of N per second. The parameters SHOULD be
// configurable; for a small/mid-size device the RFC's example
// defaults are B=10, N=10/s, and those are the defaults here — NARF
// is a host, not a high-end router, so no deviation from the RFC
// examples is warranted.
//
// Scope decision: ONE bucket per node (global), not per-interface or
// per-destination. The RFC frames the limit per node ("an IPv6 node
// MUST limit the rate of ICMPv6 error messages it originates"), and
// a single bucket is the smallest mechanism that satisfies the MUST
// without unbounded per-destination state (which would need bounded
// eviction). Trade-off, stated plainly: one destination flooding the
// stack with erroneous packets can exhaust the shared bucket and
// suppress errors to other destinations until it refills. A
// per-destination limiter is a possible follow-up if that starvation
// matters; it is not required by §2.4(f).
//
// The algorithm mirrors `crate::netfilter::IcmpRateLimit` (the IPv4
// ICMP bucket): lock-free atomics, refill from the monotonic clock,
// `try_acquire(now_ns)` takes an explicit clock so tests can inject
// time deterministically. The bucket is consulted by
// `send_icmp6_error_in`, so every originator is covered; the
// `#1727` RX-triggered error generators consume the same entry point
// (`icmp6_error_rate_limiter`) instead of growing a second limiter.

/// Token-bucket burst for originated ICMPv6 errors (RFC 4443
/// §2.4(f) example default for a small/mid-size device).
pub const ICMPV6_ERROR_RATE_LIMIT_BURST: u64 = 10;

/// Token-bucket refill rate, errors per second, for originated
/// ICMPv6 errors (RFC 4443 §2.4(f) example default for a
/// small/mid-size device).
pub const ICMPV6_ERROR_RATE_LIMIT_PER_SEC: u64 = 10;

/// Token-bucket limiter for originated ICMPv6 errors (RFC 4443
/// §2.4(f)). Lock-free: atomics only, no spinlock, so it is safe on
/// the RX-driven error paths that call `send_icmp6_error_in`.
#[derive(Debug)]
pub struct Icmp6ErrorRateLimiter {
    /// Tokens currently available.
    tokens: AtomicU64,
    /// Last refill time in nanoseconds (monotonic).
    last_refill_ns: AtomicU64,
    /// Maximum tokens / bucket capacity (B).
    capacity: AtomicU64,
    /// Refill rate in tokens per second (N).
    rate_per_sec: AtomicU64,
}

impl Icmp6ErrorRateLimiter {
    pub const fn new(burst: u64, rate_per_sec: u64) -> Self {
        Self {
            tokens: AtomicU64::new(burst),
            last_refill_ns: AtomicU64::new(0),
            capacity: AtomicU64::new(burst),
            rate_per_sec: AtomicU64::new(rate_per_sec),
        }
    }

    /// Try to consume one token. Returns `true` on success (caller
    /// may originate the ICMPv6 error), `false` on rate-limit (drop
    /// instead, returning [`Icmp6SendError::RateLimited`]).
    ///
    /// `now_ns` is the current monotonic time in nanoseconds. Tests
    /// inject this directly; production callers use
    /// [`Icmp6ErrorRateLimiter::try_acquire_now`].
    pub fn try_acquire(&self, now_ns: u64) -> bool {
        self.refill(now_ns);
        // Optimistic decrement.
        loop {
            let cur = self.tokens.load(Ordering::Acquire);
            if cur == 0 {
                return false;
            }
            if self
                .tokens
                .compare_exchange_weak(cur, cur - 1, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
            {
                return true;
            }
        }
    }

    /// [`Icmp6ErrorRateLimiter::try_acquire`] at the current
    /// monotonic time. This is the entry point originators call:
    /// `icmp6_error_rate_limiter().try_acquire_now()`.
    pub fn try_acquire_now(&self) -> bool {
        self.try_acquire(narf_scheduler::narf_time::monotonic_ns())
    }

    /// Refill based on elapsed time since the last refill.
    /// Idempotent — callers don't need to lock around it.
    fn refill(&self, now_ns: u64) {
        let last = self.last_refill_ns.load(Ordering::Acquire);
        if now_ns <= last {
            return;
        }
        let elapsed = now_ns - last;
        // Tokens-to-add = (elapsed_ns * rate) / 1e9.
        let rate = self.rate_per_sec.load(Ordering::Acquire);
        let to_add = elapsed.saturating_mul(rate) / 1_000_000_000;
        if to_add == 0 {
            return;
        }
        // CAS last_refill_ns so concurrent callers don't double-count.
        if self
            .last_refill_ns
            .compare_exchange(last, now_ns, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
        {
            return;
        }
        // Cap tokens at capacity.
        let capacity = self.capacity.load(Ordering::Acquire);
        let mut cur = self.tokens.load(Ordering::Acquire);
        loop {
            let new = core::cmp::min(capacity, cur.saturating_add(to_add));
            match self
                .tokens
                .compare_exchange_weak(cur, new, Ordering::AcqRel, Ordering::Acquire)
            {
                Ok(_) => break,
                Err(actual) => cur = actual,
            }
        }
    }

    /// Reconfigure the bucket (RFC 4443 §2.4(f): "The rate-limiting
    /// parameters SHOULD be configurable"). `burst` is B, the maximum
    /// burst size; `rate_per_sec` is N, the long-term average rate.
    /// A burst of 0 disables originated errors entirely; a rate of 0
    /// never refills. Tokens above a shrunk capacity are clamped
    /// away at once, so the new burst bound applies immediately.
    pub fn configure(&self, burst: u64, rate_per_sec: u64) {
        self.capacity.store(burst, Ordering::Release);
        self.rate_per_sec.store(rate_per_sec, Ordering::Release);
        // Clamp any surplus tokens to the new capacity.
        let mut cur = self.tokens.load(Ordering::Acquire);
        loop {
            let new = core::cmp::min(burst, cur);
            match self
                .tokens
                .compare_exchange_weak(cur, new, Ordering::AcqRel, Ordering::Acquire)
            {
                Ok(_) => break,
                Err(actual) => cur = actual,
            }
        }
    }

    /// Current burst bound (B).
    pub fn burst(&self) -> u64 {
        self.capacity.load(Ordering::Acquire)
    }

    /// Current refill rate (N, errors per second).
    pub fn rate_per_sec(&self) -> u64 {
        self.rate_per_sec.load(Ordering::Acquire)
    }

    /// Currently available tokens (smoke instrumentation).
    pub fn tokens_available(&self) -> u64 {
        self.tokens.load(Ordering::Acquire)
    }

    /// Restore the RFC 4443 §2.4(f) example defaults (B=10, N=10/s)
    /// with a full bucket. Test-only; also called from
    /// [`__reset_for_test`] so every smoke starts un-limited.
    #[doc(hidden)]
    pub fn __reset_for_test(&self) {
        self.capacity
            .store(ICMPV6_ERROR_RATE_LIMIT_BURST, Ordering::Release);
        self.rate_per_sec
            .store(ICMPV6_ERROR_RATE_LIMIT_PER_SEC, Ordering::Release);
        self.tokens
            .store(ICMPV6_ERROR_RATE_LIMIT_BURST, Ordering::Release);
        self.last_refill_ns.store(0, Ordering::Release);
    }
}

/// The node's single originated-ICMPv6-error token bucket
/// (RFC 4443 §2.4(f), defaults B=10, N=10/s).
static ICMP6_ERROR_RATE_LIMIT: Icmp6ErrorRateLimiter = Icmp6ErrorRateLimiter::new(
    ICMPV6_ERROR_RATE_LIMIT_BURST,
    ICMPV6_ERROR_RATE_LIMIT_PER_SEC,
);

/// The global originated-ICMPv6-error rate limiter. This is the
/// small entry point every error originator consumes — including the
/// #1727 RX-triggered error generators, which are specified as
/// subject to this limit: call `try_acquire_now()` before
/// originating, and drop (returning [`Icmp6SendError::RateLimited`])
/// when it returns `false`. `send_icmp6_error_in` already does this
/// for the send path itself, so generators that go through it are
/// covered without a second check.
pub fn icmp6_error_rate_limiter() -> &'static Icmp6ErrorRateLimiter {
    &ICMP6_ERROR_RATE_LIMIT
}

/// Originate an ICMPv6 error message for `invoking` (RFC 4443 §3).
/// `src_ip` is this node's address the error is sent from (the
/// address the invoking packet was destined to); the error's
/// destination is copied from the invoking packet's source (RFC 4443
/// §3, "Destination Address"). The invoking packet is quoted up to
/// the minimum-IPv6-MTU bound (RFC 4443 §2.4(c)) and the §2.4(e)
/// suppression rules are applied — a suppressed error returns
/// `ErrorSuppressed` and sends nothing. The §2.4(f) token bucket
/// ([`icmp6_error_rate_limiter`]) is then consulted: an exhausted
/// bucket returns `RateLimited` and sends nothing, so the §2.4(e)/(f)
/// restrictions take precedence over any requirement to originate an
/// error, as §2.4 requires. Callers no longer need to self-throttle
/// per-packet on a fast path — the limiter bounds the originated
/// rate — but they must still only originate errors for packets the
/// stack itself drops for a specific reason.
///
/// The (e.4)/(e.5) link-layer multicast/broadcast checks still need
/// the RX path to forward the L2 destination: [`rx_frame_l2`] threads
/// it through as [`L2Dst`], and the #1727 RX-triggered generators
/// suppress themselves on a link-layer multicast/broadcast frame.
/// Callers of this entry point that cannot see the L2 destination
/// (notably the test-only [`rx_frame`]) pass [`L2Dst::Unknown`], which
/// fails open — the checks cannot be evaluated without the address.
pub fn send_icmp6_error(
    iface_name: &str,
    src_ip: [u8; 16],
    kind: Icmp6ErrorKind,
    invoking: &[u8],
) -> Result<(), Icmp6SendError> {
    let net_ns_id = crate::iface::lookup(iface_name)
        .map(|entry| entry.net_ns_id)
        .unwrap_or(0);
    send_icmp6_error_in(net_ns_id, iface_name, src_ip, kind, invoking)
}

pub fn send_icmp6_error_in(
    net_ns_id: u64,
    iface_name: &str,
    src_ip: [u8; 16],
    kind: Icmp6ErrorKind,
    invoking: &[u8],
) -> Result<(), Icmp6SendError> {
    if !error_may_originate(kind, invoking) {
        return Err(Icmp6SendError::ErrorSuppressed);
    }
    // RFC 4443 §2.4(f): limit the rate of originated errors. The
    // bucket is checked after the §2.4(e) suppression rules so a
    // suppressed error never burns a token, and before any frame is
    // built or queued so a limited error costs nothing.
    if !ICMP6_ERROR_RATE_LIMIT.try_acquire_now() {
        mib::of(net_ns_id, iface_name).icmp(Icmp6::OutRateLimitHost);
        return Err(Icmp6SendError::RateLimited);
    }
    // §3: the error's destination is the invoking packet's source.
    let dst_ip: [u8; 16] = invoking[8..24].try_into().unwrap();
    let body = kind.body(invoking);
    send_icmp6_in(
        net_ns_id,
        iface_name,
        src_ip,
        dst_ip,
        &body,
        icmp6_hop_limit(net_ns_id, iface_name, &src_ip, &dst_ip),
    )
}

/// The hop limit of an ICMPv6 message that no socket sends (`ip6_sk_dst_hoplimit`).
fn icmp6_hop_limit(net_ns_id: u64, device: &str, src: &[u8; 16], dst: &[u8; 16]) -> u8 {
    let flow = crate::ipv6::route::Flow6 {
        src: *src,
        proto: NEXT_HEADER_ICMPV6,
        ..Default::default()
    };
    crate::ipv6::route::hop_limit_in(net_ns_id, dst, device, &flow)
}

// ── Inbound dispatch ────────────────────────────────────────────────
//
// #1727 RX-triggered ICMPv6 error generation points (each goes through
// `send_icmp6_error_in`, so the §2.4(e) suppression + §2.4(f) rate
// limit apply to every one):
//   (a) UDP RX with no listener → Destination Unreachable code 4,
//       in `handle_udp6` (Linux `__udp6_lib_rcv`). LIVE.
//   (b) Packet Too Big for forwarded packets exceeding the next-hop
//       MTU → NOT APPLICABLE: there is no IPv6 forwarding path in
//       this tree (`ip_forward::try_forward` is IPv4-only and
//       `tcp_stack::dispatch_l3` has no IPv6 arm), and a host that
//       does not forward has nothing to generate (Linux `ip6_forward`
//       is only reached when forwarding is enabled). The PTB builder
//       stays available for the forwarding lane that owns this.
//   (c) Time Exceeded code 1 on fragment reassembly timeout, in the
//       fragment branch below (Linux `ip6_expire_frag_queue`). LIVE.
//   (d) RFC 4443 §2.4(e.4)/(e.5) link-layer suppression: the L2
//       destination is threaded through as `L2Dst`. LIVE for the
//       generators below; `send_icmp6_error_in` itself cannot see it.

/// Class of the link-layer destination a frame arrived on, for the
/// RFC 4443 §2.4(e.4)/(e.5) suppression checks: no error may be
/// originated for a packet received as a link-layer multicast or
/// broadcast. The broadcast address has the I/G bit set, so one
/// class covers both rules.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum L2Dst {
    /// The L2 destination is not known (legacy/test entry point):
    /// the (e.4)/(e.5) checks cannot be evaluated and fail open.
    Unknown,
    /// Unicast L2 destination: errors may be originated.
    Unicast,
    /// Link-layer multicast or broadcast destination: the #1727
    /// generators suppress themselves.
    Multicast,
}

impl L2Dst {
    /// Classify an Ethernet destination MAC by the I/G bit (LSB of
    /// the first octet).
    pub fn from_mac(dst_mac: [u8; 6]) -> Self {
        if dst_mac[0] & 1 != 0 {
            L2Dst::Multicast
        } else {
            L2Dst::Unicast
        }
    }
}

/// Inbound dispatch — call from the IPv6 RX hook in `tcp_stack`.
/// `iface` is the iface name on which the frame arrived. Returns
/// `true` iff the frame was recognised.
///
/// The L2 destination is unknown through this entry point, so the
/// §2.4(e.4)/(e.5) checks fail open; production callers that have
/// the Ethernet header use [`rx_frame_l2`].
pub fn rx_frame(iface: &str, frame_after_eth: &[u8]) -> bool {
    rx_frame_l2(iface, frame_after_eth, L2Dst::Unknown)
}

/// [`rx_frame`] for a packet whose driver set `CHECKSUM_UNNECESSARY`
/// (`csum_unnecessary`): `tcp_v6_rcv`, `udp6_csum_init` and `icmpv6_rcv`
/// skip their checksum (`skb_csum_unnecessary`). A reassembled datagram
/// skips it only when every fragment was `CHECKSUM_UNNECESSARY`
/// (`inet_frag_reasm_finish`). `iface` is a device of namespace `net_ns_id`.
pub fn rx_frame_csum(
    net_ns_id: u64,
    iface: &str,
    frame_after_eth: &[u8],
    csum_unnecessary: bool,
) -> bool {
    rx_frame_l2_at_csum(
        net_ns_id,
        iface,
        None,
        frame_after_eth,
        L2Dst::Unknown,
        narf_scheduler::narf_time::monotonic_ns(),
        csum_unnecessary,
    )
}

/// [`rx_frame_csum`] for a packet that the device `iface` of namespace
/// `net_ns_id` received for the ipvlan device `l3s`: it passes the netfilter
/// hooks here and goes on there.
pub(crate) fn rx_l3s(
    net_ns_id: u64,
    iface: &str,
    l3s: &crate::ipvlan::L3s,
    frame_after_eth: &[u8],
    csum_unnecessary: bool,
) -> bool {
    rx_frame_l2_at_csum(
        l3s.0,
        &l3s.1,
        Some((net_ns_id, iface)),
        frame_after_eth,
        L2Dst::Unknown,
        narf_scheduler::narf_time::monotonic_ns(),
        csum_unnecessary,
    )
}

/// [`rx_frame`] with the link-layer destination class, for the
/// RFC 4443 §2.4(e.4)/(e.5) suppression checks. Production callers
/// classify the Ethernet destination MAC with [`L2Dst::from_mac`].
pub fn rx_frame_l2(iface: &str, frame_after_eth: &[u8], l2_dst: L2Dst) -> bool {
    rx_frame_l2_at(
        iface,
        frame_after_eth,
        l2_dst,
        narf_scheduler::narf_time::monotonic_ns(),
    )
}

/// [`rx_frame_l2`] with an explicit clock, so the fragment
/// reassembly timeout (and its Time Exceeded) can be exercised
/// deterministically.
#[doc(hidden)]
pub fn rx_frame_l2_at(iface: &str, frame_after_eth: &[u8], l2_dst: L2Dst, now_ns: u64) -> bool {
    let net_ns_id = crate::iface::lookup(iface).map_or(0, |entry| entry.net_ns_id);
    rx_frame_l2_at_csum(
        net_ns_id,
        iface,
        None,
        frame_after_eth,
        l2_dst,
        now_ns,
        false,
    )
}

/// `hooks_at` is the device with its namespace where the packet meets the
/// netfilter hooks, if that is not `iface` ([`rx_l3s`]).
fn rx_frame_l2_at_csum(
    net_ns_id: u64,
    iface: &str,
    hooks_at: Option<(u64, &str)>,
    frame_after_eth: &[u8],
    l2_dst: L2Dst,
    now_ns: u64,
    csum_unnecessary: bool,
) -> bool {
    // `ip6_rcv_core`, before anything looks at the payload.
    let counters = mib::of(net_ns_id, iface);
    counters.received(frame_after_eth);
    if crate::ipv6::conf::is_disabled(net_ns_id, iface) {
        counters.ip(Ip6::InDiscards, 1);
        return false;
    }
    let ip = Ipv6Header::decode(frame_after_eth).ok();
    let ip = ip.filter(|ip| !crate::ip_local::is_martian6(iface, &ip.src_ip, &ip.dst_ip));
    let Some(ip) = ip else {
        counters.ip(Ip6::InHdrErrors, 1);
        return false;
    };
    if frame_after_eth.len() < IPV6_HDR_LEN + ip.payload_length as usize {
        counters.ip(Ip6::InTruncatedPkts, 1);
        return false;
    }
    let payload = &frame_after_eth[IPV6_HDR_LEN..IPV6_HDR_LEN + ip.payload_length as usize];
    // Validate the checksum on ICMPv6 / UDP / TCP via the pseudo header.
    let nh = ip.next_header;
    let (hooks_ns, hooks_dev) = hooks_at.unwrap_or((net_ns_id, iface));
    // With the mark that the hooks leave it.
    let passes_in = |packet: &[u8], csum_unnecessary: bool| {
        let passed = crate::netfilter::ipv6_hooks(
            hooks_ns,
            &HOOKS_IN,
            hooks_dev,
            "",
            packet,
            csum_unnecessary,
            None,
        )?;
        if hooks_at.is_some() {
            crate::ipvlan::nf_input(iface, packet.len());
        }
        Some(passed.mark)
    };
    // The chains see fragments, unless connections are tracked: then they see
    // the datagram once it is whole (`ipv6_defrag`).
    let fragment_at = crate::rx_headers::fragment_header_at(nh, payload);
    let defrag = fragment_at.is_some() && crate::netfilter::filter::tracks_ipv6(hooks_ns);
    let mut mark = 0;
    if !defrag {
        let packet = &frame_after_eth[..IPV6_HDR_LEN + payload.len()];
        let Some(passed) = passes_in(packet, csum_unnecessary) else {
            return false;
        };
        mark = passed;
    }
    // Handle a single Fragment header up front (RFC 8200 §4.5), behind the
    // headers that every fragment has.
    if let Some(at) = fragment_at {
        if payload.len() < at + 8 {
            return false;
        }
        let ifindex = crate::iface::ifindex_of_in(net_ns_id, iface).unwrap_or(0);
        let (done, expired) = reassemble_in(
            now_ns,
            Fragment6 {
                net_ns_id,
                iface,
                ifindex,
                src: ip.src_ip,
                dst: ip.dst_ip,
                header: &payload[at..at + 8],
                payload: &payload[at + 8..],
                // A frame received as link-layer multicast or broadcast is
                // owed no error (§2.4(e.4)/(e.5)).
                invoking: if l2_dst == L2Dst::Multicast {
                    &[]
                } else {
                    frame_after_eth
                },
                csum_unnecessary,
            },
            (nh, &payload[..at]),
        );
        let (assembled, rest) = done.unzip();
        expired.iter().for_each(send_reassembly_timeout);
        counters.ip(Ip6::ReasmReqds, 1);
        let (next_nh, body, reasm_csum_unnecessary) = match assembled {
            Some(t) => {
                counters.ip(Ip6::ReasmOKs, 1);
                t
            }
            None => return true, // got the fragment, waiting for more
        };
        // Reconstruct the invoking (reassembled) packet for the L4
        // handlers: the decoded header with the reassembled length
        // and next-header, plus the reassembled body.
        let mut hdr = ip;
        let Unfragmented {
            before,
            protocol,
            max_size,
        } = rest.unwrap_or_default();
        hdr.next_header = if before.is_empty() { next_nh } else { protocol };
        let mut body_of_packet = crate::rx_headers::followed_by(before, next_nh);
        body_of_packet.extend_from_slice(&body);
        let Ok(payload_length) = u16::try_from(body_of_packet.len()) else {
            return false;
        };
        hdr.payload_length = payload_length;
        let mut invoking = hdr.encode().to_vec();
        invoking.extend_from_slice(&body_of_packet);
        if defrag {
            let Some(passed) = passes_in(&invoking, reasm_csum_unnecessary) else {
                return false;
            };
            mark = passed;
        }
        // What was cut may begin with destination options.
        let Some(l4) = skip_extension_headers(hdr.next_header, &body_of_packet) else {
            return false;
        };
        return dispatch_l4(
            net_ns_id,
            iface,
            ip.src_ip,
            ip.dst_ip,
            crate::udp_sock::RxIpMeta {
                ttl: ip.hop_limit,
                tos: ip.traffic_class,
            },
            l4.proto,
            &body_of_packet[l4.offset..],
            Icmp6ErrorCtx {
                invoking: &invoking,
                l2_dst,
                csum_unnecessary: reasm_csum_unnecessary,
                fragmented: true,
                frag_max: max_size,
                mark,
            },
        );
    }
    let l4 = match skip_extension_headers(nh, payload) {
        Some(l) => l,
        None => return false,
    };
    let invoking = &frame_after_eth[..IPV6_HDR_LEN + ip.payload_length as usize];
    dispatch_l4(
        net_ns_id,
        iface,
        ip.src_ip,
        ip.dst_ip,
        crate::udp_sock::RxIpMeta {
            ttl: ip.hop_limit,
            tos: ip.traffic_class,
        },
        l4.proto,
        &payload[l4.offset..],
        Icmp6ErrorCtx {
            invoking,
            l2_dst,
            csum_unnecessary,
            fragmented: l4.fragmented,
            frag_max: 0,
            mark,
        },
    )
}

/// The context an L4 handler needs to originate an ICMPv6 error in
/// reply to the packet being dispatched (RFC 4443 §2.4(e)): the
/// invoking packet, quoted in the error body (§3), and the class of
/// the link-layer destination it arrived on, which gates whether an
/// error may be originated at all (§2.4(e.4)/(e.5)). The two travel
/// together.
struct Icmp6ErrorCtx<'a> {
    invoking: &'a [u8],
    l2_dst: L2Dst,
    /// The driver set `CHECKSUM_UNNECESSARY` (never for a reassembled
    /// datagram): the L4 handlers skip their checksum.
    csum_unnecessary: bool,
    /// The packet had a Fragment header (`IP6SKB_FRAGMENTED`).
    fragmented: bool,
    /// `IP6CB(skb)->frag_max_size`, 0 for a packet without one.
    frag_max: u32,
    /// `skb->mark`.
    mark: u32,
}

#[allow(clippy::too_many_arguments)]
fn dispatch_l4(
    net_ns_id: u64,
    iface: &str,
    src_ip: [u8; 16],
    dst_ip: [u8; 16],
    meta: crate::udp_sock::RxIpMeta,
    proto: u8,
    l4: &[u8],
    err_ctx: Icmp6ErrorCtx<'_>,
) -> bool {
    let csum_unnecessary = err_ctx.csum_unnecessary;
    let transport = err_ctx.invoking.len().saturating_sub(l4.len());
    let _received = crate::reuseport::received::packet(err_ctx.invoking, transport, proto);
    let asked = proto != NEXT_HEADER_TCP || crate::tcp::pkt_options::wanted();
    let _headers = asked.then(|| RxHeadersScope::of(err_ctx.invoking, transport, err_ctx.frag_max));
    // IPsec: ESP / AH / ESP-in-UDP, and the inbound policy check.
    if crate::xfrm::active() {
        let packet = err_ctx.invoking;
        let done = crate::xfrm::input::dispatch6(net_ns_id, iface, proto, l4.len(), packet);
        if let Some(done) = done {
            return done;
        }
    }
    // `ip6_protocol_deliver_rcu`.
    let raw = proto != NEXT_HEADER_ICMPV6
        && crate::ipv6::raw::deliver(&crate::ipv6::raw::Received {
            net_ns_id,
            iface,
            source: src_ip,
            destination: dst_ip,
            protocol: proto,
            hop_limit: meta.ttl,
            traffic_class: meta.tos,
            body: l4,
        });
    let known = matches!(
        proto,
        NEXT_HEADER_ICMPV6
            | NEXT_HEADER_UDP
            | NEXT_HEADER_TCP
            | NEXTHDR_NONE
            | IPPROTO_ESP
            | IPPROTO_AH
            | IPPROTO_COMP
    );
    let what = if known || raw {
        Ip6::InDelivers
    } else {
        Ip6::InUnknownProtos
    };
    mib::of(net_ns_id, iface).ip(what, 1);
    match proto {
        NEXT_HEADER_ICMPV6 => {
            handle_icmp6(net_ns_id, iface, src_ip, dst_ip, meta.ttl, l4, &err_ctx)
        }
        NEXT_HEADER_UDP => handle_udp6(net_ns_id, iface, src_ip, dst_ip, meta, l4, err_ctx),
        NEXT_HEADER_TCP => {
            let rx = crate::tcp::ip_fields::Arrived {
                dif: crate::iface::ifindex_of_in(net_ns_id, iface).unwrap_or(0),
                ttl: meta.ttl,
                tos: meta.tos,
                flow_label: flowinfo_of(err_ctx.invoking) & 0x000f_ffff,
                mark: err_ctx.mark,
            };
            handle_tcp6(net_ns_id, src_ip, dst_ip, l4, rx, csum_unnecessary)
        }
        // `ipv6_nodata_rcv`.
        NEXTHDR_NONE => true,
        // `xfrm6_rcv` without any state.
        IPPROTO_ESP | IPPROTO_AH | IPPROTO_COMP => raw,
        _ if raw => true,
        _ => {
            // `ICMPV6_UNK_NEXTHDR`.
            if err_ctx.l2_dst != L2Dst::Multicast {
                let place = next_header_at(err_ctx.invoking, transport) as u32;
                let kind = Icmp6ErrorKind::ParameterProblem(1, place);
                let _ = send_icmp6_error_in(net_ns_id, iface, dst_ip, kind, err_ctx.invoking);
            }
            false
        }
    }
}

/// `IP6CB(skb)->nhoff`: where `packet`, whose upper layer is at `transport`, has the number of
/// that.
fn next_header_at(packet: &[u8], transport: usize) -> usize {
    let (mut place, mut at) = (6, IPV6_HDR_LEN);
    while at < transport {
        let len = match packet.get(place) {
            Some(&NEXT_HEADER_FRAGMENT) => 0,
            _ => usize::from(packet.get(at + 1).copied().unwrap_or(0)),
        };
        place = at;
        at += (len + 1) * 8;
    }
    place
}

fn handle_tcp6(
    net_ns_id: u64,
    src_ip: [u8; 16],
    dst_ip: [u8; 16],
    segment: &[u8],
    rx: crate::tcp::ip_fields::Arrived,
    csum_unnecessary: bool,
) -> bool {
    if !csum_unnecessary && pseudo_checksum(src_ip, dst_ip, NEXT_HEADER_TCP, segment) != 0 {
        crate::tcp::snmp::received_corrupt(net_ns_id, segment);
        return true;
    }
    crate::tcp::core::handle_segment6_from(net_ns_id, src_ip, dst_ip, segment, rx);
    true
}

fn handle_udp6(
    net_ns_id: u64,
    iface: &str,
    src_ip: [u8; 16],
    dst_ip: [u8; 16],
    meta: crate::udp_sock::RxIpMeta,
    datagram: &[u8],
    err_ctx: Icmp6ErrorCtx<'_>,
) -> bool {
    const UDP_HDR_LEN: usize = 8;
    let counters = mib::of(net_ns_id, iface);
    if datagram.len() < UDP_HDR_LEN {
        counters.udp(Udp6::InErrors);
        return true;
    }
    let length = u16::from_be_bytes([datagram[4], datagram[5]]) as usize;
    // IPv6 UDP jumbograms use a zero length and require a Jumbo Payload
    // option. That extension is not accepted by this stack yet, so zero and
    // ordinary malformed lengths are silently discarded.
    if length < UDP_HDR_LEN || length > datagram.len() {
        counters.udp(Udp6::InErrors);
        return true;
    }
    let datagram = &datagram[..length];
    // Unlike IPv4, a zero UDP checksum is forbidden for IPv6 (RFC 8200 §8.1).
    // `udp6_csum_init`: `CHECKSUM_UNNECESSARY` skips the verification, not
    // the zero-checksum refusal (`udp6_csum_zero_error` runs first).
    if datagram[6..8] == [0, 0]
        || (!err_ctx.csum_unnecessary
            && pseudo_checksum(src_ip, dst_ip, NEXT_HEADER_UDP, datagram) != 0)
    {
        counters.udp(Udp6::InCsumErrors);
        counters.udp(Udp6::InErrors);
        return true;
    }
    let src_port = u16::from_be_bytes([datagram[0], datagram[1]]);
    let dst_port = u16::from_be_bytes([datagram[2], datagram[3]]);
    let ifindex = crate::iface::ifindex_of_in(net_ns_id, iface).unwrap_or(0);
    // `encap_rcv` of a UDP tunnel socket (a `wireguard` device's).
    if crate::wireguard::device::encap_rcv_v6(net_ns_id, src_ip, dst_ip, datagram, ifindex) {
        return true;
    }
    let delivered = crate::udp_sock::user_deliver(
        net_ns_id,
        &src_ip,
        src_port,
        &dst_ip,
        dst_port,
        &datagram[UDP_HDR_LEN..],
        ifindex,
        meta,
    );
    counters.udp(if delivered {
        Udp6::InDatagrams
    } else if dst_ip[0] == 0xff {
        // `__udp6_lib_mcast_deliver`.
        Udp6::IgnoredMulti
    } else {
        Udp6::NoPorts
    });
    // #1727(a): no listener consumed the datagram. Linux
    // `__udp6_lib_rcv` answers that with Destination Unreachable
    // code 4 (port unreachable) — after the checksum validation
    // above, as here. The in-kernel socket table has no IPv6 demux
    // (`deliver_in` is IPv4-only), so the userspace delivery hook IS
    // the listener check for IPv6: `false` means no socket, in-kernel
    // or userspace, owns the port. The error goes through
    // `send_icmp6_error_in`, so the §2.4(e) suppression (including
    // (e.3) multicast destination) and the §2.4(f) rate limit apply;
    // a link-layer multicast/broadcast frame suppresses per
    // §2.4(e.4)/(e.5). Every failure drops silently.
    if !delivered && err_ctx.l2_dst != L2Dst::Multicast {
        let _ = send_icmp6_error_in(
            net_ns_id,
            iface,
            dst_ip,
            Icmp6ErrorKind::DestinationUnreachable(4),
            err_ctx.invoking,
        );
    }
    true
}

fn handle_icmp6(
    net_ns_id: u64,
    iface: &str,
    src_ip: [u8; 16],
    dst_ip: [u8; 16],
    hop_limit: u8,
    body: &[u8],
    ctx: &Icmp6ErrorCtx<'_>,
) -> bool {
    // `ndisc_rcv`: neighbour discovery with a hop limit other than 255 came
    // through a router, so its sender is not on this link (RFC 4861 §6.1,
    // §7.1, §8.1), and it is never fragmented (RFC 6980 §5), unless
    // `suppress_frag_ndisc` is off. The raw sockets
    // that read router messages see them even so (`raw6_local_deliver`) and
    // check the hop limit themselves.
    let from_link = hop_limit == ICMPV6_ND_HOP_LIMIT
        && !(ctx.fragmented && device_in(net_ns_id, iface, Key::SuppressFragNdisc) != 0);
    // Raw ICMPv6 sockets learn the ingress device and hop limit
    // (`inet6_iif(skb)`, `ipv6_hdr(skb)->hop_limit`).
    let ifindex = crate::iface::ifindex_of_in(net_ns_id, iface).unwrap_or(0);
    let counters = mib::of(net_ns_id, iface);
    counters.icmp(Icmp6::InMsgs);
    let hdr = match Icmpv6Header::decode(body) {
        Some(h) => h,
        None => {
            counters.icmp(Icmp6::InErrors);
            return false;
        }
    };
    let arrived = || icmp6_sock::Icmp6Rx {
        ifindex,
        hop_limit,
        flowinfo: flowinfo_of(ctx.invoking),
        hwtstamp_ns: crate::sock_tstamp::current_rx_hwtstamp(),
        ..icmp6_sock::Icmp6Rx::between(src_ip, dst_ip)
    };
    // Validate the upper-layer checksum (`icmpv6_rcv` →
    // `skb_checksum_validate`: skipped under `CHECKSUM_UNNECESSARY`).
    let computed = if ctx.csum_unnecessary {
        0
    } else {
        pseudo_checksum(src_ip, dst_ip, NEXT_HEADER_ICMPV6, body)
    };
    if computed != 0 {
        // RFC 4443 §2.4 / RFC 4861 §6.1, §7.1: a message whose checksum
        // does not verify is silently discarded — before it can touch the
        // neighbour cache, the router list or SLAAC state. Claim it
        // (return true) so raw-socket consumers don't re-process the bytes.
        counters.icmp(Icmp6::InCsumErrors);
        counters.icmp(Icmp6::InErrors);
        icmp6_sock::deliver_damaged(net_ns_id, &arrived(), body);
        return true;
    }
    counters.icmp_message(hdr.typ, false);
    // `rawv6_local_deliver`, to the sockets of the arrival device's namespace.
    let deliver_raw = || icmp6_sock::deliver(net_ns_id, &arrived(), body);
    // Also what the host does not take below.
    if matches!(
        hdr.typ,
        ICMPV6_NEIGHBOR_SOLICITATION | ICMPV6_NEIGHBOR_ADVERTISEMENT | ICMPV6_REDIRECT
    ) {
        deliver_raw();
    }
    match hdr.typ {
        ICMPV6_DESTINATION_UNREACHABLE | ICMPV6_TIME_EXCEEDED | ICMPV6_PARAMETER_PROBLEM => {
            let segment = quoted_segment6(body).filter(|(local, peer, _)| {
                !crate::tcp::ip_fields::refuses_error6(net_ns_id, ifindex, *local, *peer, hop_limit)
            });
            let opening = segment.and_then(|(local, peer, seq)| {
                crate::tcp::icmp_error::opening6(net_ns_id, ifindex, local, peer, seq)
            });
            let rx = ErrorRx::now(dst_ip, ifindex, hop_limit, class_of(ctx.invoking));
            notify_quoted6(net_ns_id, src_ip, body, rx, opening);
            if let Some((local, peer, seq)) = segment {
                crate::tcp::core::signal_icmp6_error_in(
                    net_ns_id, ifindex, peer.0, peer.1, local.0, local.1, hdr.typ, hdr.code, seq,
                );
            }
            deliver_raw();
            true
        }
        ICMPV6_PACKET_TOO_BIG => {
            update_path_mtu(net_ns_id, iface, ifindex, hop_limit, body);
            let rx = ErrorRx::now(dst_ip, ifindex, hop_limit, class_of(ctx.invoking));
            notify_quoted6(net_ns_id, src_ip, body, rx, None);
            deliver_raw();
            true
        }
        ICMPV6_ECHO_REQUEST => {
            // Build a matching Echo Reply and transmit it (RFC 4443
            // §4.2: id, sequence and data are echoed unmodified).
            // `raw6_local_deliver`: raw sockets see the request too.
            deliver_raw();
            if body.len() < 8 {
                return false;
            }
            // No reply is addressable to the Unspecified Address or
            // to a multicast source.
            if src_ip == [0; 16] || src_ip[0] == 0xff {
                return true;
            }
            let id = u16::from_be_bytes([body[4], body[5]]);
            let seq = u16::from_be_bytes([body[6], body[7]]);
            let payload = &body[8..];
            let reply = icmp6_sock::build_echo_reply(id, seq, payload);
            // RFC 4443 §2.2(a)/(b) + §4.2: a unicast request is
            // answered from the address it was sent to; a
            // multicast/anycast request from a unicast address of
            // the receiving interface.
            let src = if dst_ip[0] == 0xff {
                match crate::ipv6::addrs::source_for(net_ns_id, iface, &src_ip) {
                    Some(addr) => addr,
                    None => return true,
                }
            } else {
                dst_ip
            };
            // `icmpv6_echo_reply`: with the traffic class of the request, and its flow label
            // if `flowlabel_reflect` says so.
            let headers = flowlabel::echo_reply(net_ns_id, flowinfo_of(ctx.invoking));
            let send_icmp6_in = |ns, dev: &str, from, to, message: &[u8], hop_limit| {
                let mut tx = Icmp6TxOpts::default();
                tx.by.tos = class_of(ctx.invoking);
                let headers = &headers;
                send_icmp6_headers_in(ns, dev, from, to, message, hop_limit, 0, tx, headers, None)
            };
            // A cold neighbor cache queues the reply (NeighborPending)
            // and solicits; any other send failure drops it silently
            // — the request itself was already consumed.
            let _ = send_icmp6_in(
                net_ns_id,
                iface,
                src,
                src_ip,
                &reply,
                icmp6_hop_limit(net_ns_id, iface, &src, &src_ip),
            );
            true
        }
        ICMPV6_ECHO_REPLY => {
            deliver_raw();
            true
        }
        ICMPV6_NEIGHBOR_SOLICITATION | ICMPV6_NEIGHBOR_ADVERTISEMENT | ICMPV6_REDIRECT
            if !from_link =>
        {
            true
        }
        // RFC 4861 §7.1.1: a DAD probe goes to the solicited-node group.
        ICMPV6_NEIGHBOR_SOLICITATION
            if src_ip == [0; 16]
                && dst_ip != crate::ipv6::addrs::solicited_node_multicast(&dst_ip) =>
        {
            true
        }
        ICMPV6_NEIGHBOR_SOLICITATION => {
            match ndp::on_ns_in(net_ns_id, iface, src_ip, None, dst_ip[0] == 0xff, body) {
                ndp::NdRxResult::SendBody {
                    body: na_body,
                    src_ip: na_src,
                    dst_ip: na_dst,
                    dst_mac,
                } => {
                    // Transmit the solicited NA (RFC 4861 §7.2.4). When the
                    // solicitation carried a Source LL Address option the
                    // link-layer destination is known and the NA goes
                    // straight to it; otherwise the transmit path resolves
                    // it via the neighbor cache (queueing + soliciting on
                    // a miss) or maps it for a multicast destination
                    // (the DAD-probe reply to ff02::1).
                    match dst_mac {
                        Some(mac) => {
                            if let Some(snap) = crate::iface::lookup_in(net_ns_id, iface) {
                                let _ = emit_icmp6_frame(
                                    &snap,
                                    mac,
                                    na_src,
                                    na_dst,
                                    ICMPV6_ND_HOP_LIMIT,
                                    &na_body,
                                );
                            }
                        }
                        None => {
                            let _ = send_icmp6_in(
                                net_ns_id,
                                iface,
                                na_src,
                                na_dst,
                                &na_body,
                                ICMPV6_ND_HOP_LIMIT,
                            );
                        }
                    }
                    true
                }
                ndp::NdRxResult::Updated => true,
                ndp::NdRxResult::DadConflict(addr) => {
                    slaac::dad_failed(iface, &addr);
                    true
                }
                ndp::NdRxResult::Ignored => false,
            }
        }
        // RFC 4861 §7.1.2: an advertisement to a group answers nobody's
        // solicitation.
        ICMPV6_NEIGHBOR_ADVERTISEMENT
            if dst_ip[0] == 0xff
                && body.get(4).is_some_and(|flags| {
                    (u32::from(*flags) << 24) & crate::pkt_ipv6::NA_FLAG_SOLICITED != 0
                }) =>
        {
            true
        }
        ICMPV6_NEIGHBOR_ADVERTISEMENT => match ndp::on_na_in(net_ns_id, iface, src_ip, body) {
            ndp::NdRxResult::DadConflict(addr) => {
                slaac::dad_failed(iface, &addr);
                true
            }
            _ => true,
        },
        ICMPV6_ROUTER_ADVERTISEMENT => {
            // `ndisc_router_discovery`: a device whose `accept_ra` is off
            // takes no router, route, prefix or MTU from the RA
            // (`ipv6_accept_ra`). NetworkManager turns it off on the
            // devices it manages and reads the RA itself, from the raw
            // socket below.
            if from_link {
                take_advertisement(net_ns_id, iface, src_ip, body);
            }
            deliver_raw();
            true
        }
        ICMPV6_ROUTER_SOLICITATION => {
            // Hosts do not respond, and that of a router is radvd's to give.
            if from_link {
                ndp::on_rs_in(net_ns_id, iface, src_ip, body);
            }
            deliver_raw();
            true
        }
        ICMPV6_REDIRECT => {
            let _ = ndp::on_redirect_in(net_ns_id, iface, src_ip, body);
            true
        }
        _ => {
            deliver_raw();
            true
        }
    }
}

/// A router advertisement, and `addrconf_prefix_rcv` for its prefixes: SLAAC over
/// each autonomous one while the device's `autoconf` is on, with RFC 8981 temporary
/// addresses while `use_tempaddr` is above 0.
#[inline(never)]
fn take_advertisement(net_ns_id: u64, iface: &str, router: [u8; 16], body: &[u8]) {
    let now = narf_scheduler::narf_time::monotonic_ns();
    let Some(info) = ndp::on_ra_in(net_ns_id, iface, router, body, now) else {
        return;
    };
    if !narf_lib::sysctl::ipv6::autoconf(iface) {
        return;
    }
    let mac = crate::iface::lookup_in(net_ns_id, iface).map_or([0u8; 6], |dev| dev.mac);
    let cfg = slaac::SlaacConfig {
        optimistic: info.sllao && crate::ipv6::addrs::optimistic_flag(net_ns_id, iface) != 0,
    };
    for pio in info.prefixes.iter().filter(|pio| pio.autonomous) {
        slaac::process_pio(iface, mac, pio, cfg, now);
    }
}

// ── Errors for UDP sockets (`__udp6_lib_err`) ───────────────────────

/// An ICMPv6 error about a UDP datagram that `local` sent to `peer`.
#[derive(Clone, Debug)]
pub struct Udp6IcmpError {
    pub net_ns_id: u64,
    /// The interface the error arrived on, 0 if unknown.
    pub ifindex: u32,
    /// Who sent the error.
    pub offender_ip: [u8; 16],
    pub local_ip: [u8; 16],
    pub local_port: u16,
    pub peer_ip: [u8; 16],
    pub peer_port: u16,
    pub icmp_type: u8,
    pub icmp_code: u8,
    /// The error's second word: the MTU of a Packet Too Big, the pointer of a
    /// Parameter Problem (`ee_info`).
    pub info: u32,
    /// See [`icmpv6_err_convert`].
    pub errno: i32,
    pub fatal: bool,
    /// As much of the datagram's payload as the error quotes, which
    /// `recvmsg(MSG_ERRQUEUE)` returns.
    pub payload: Vec<u8>,
    /// How the error arrived.
    pub rx: ErrorRx<[u8; 16]>,
}

/// `icmpv6_err_convert`: the errno of an ICMPv6 error, and whether a connected
/// socket hears of it without asking for errors (`IPV6_RECVERR`).
pub fn icmpv6_err_convert(icmp_type: u8, icmp_code: u8) -> (i32, bool) {
    use narf_lib::errno as e;
    let (errno, fatal) = match (icmp_type, icmp_code) {
        (ICMPV6_DESTINATION_UNREACHABLE, 0) => (e::ENETUNREACH, false),
        (ICMPV6_DESTINATION_UNREACHABLE, 2 | 3) => (e::EHOSTUNREACH, false),
        (ICMPV6_DESTINATION_UNREACHABLE, 4) => (e::ECONNREFUSED, true),
        (ICMPV6_DESTINATION_UNREACHABLE, 1 | 5 | 6) => (e::EACCES, true),
        (ICMPV6_DESTINATION_UNREACHABLE | ICMPV6_PARAMETER_PROBLEM, _) => (e::EPROTO, true),
        (ICMPV6_PACKET_TOO_BIG, _) => (e::EMSGSIZE, false),
        (ICMPV6_TIME_EXCEEDED, _) => (e::EHOSTUNREACH, false),
        _ => (e::EPROTO, false),
    };
    (errno as i32, fatal)
}

/// Tells the userspace layer's AF_INET6 datagram sockets of an error.
pub type Udp6ErrorHook = fn(&Udp6IcmpError);

static UDP6_ERROR_HOOK: IrqSafeSpinLock<Option<Udp6ErrorHook>> = IrqSafeSpinLock::new(None);

/// Install the userspace layer's error input. Called once at boot.
pub fn install_udp6_error_hook(hook: Udp6ErrorHook) {
    *UDP6_ERROR_HOOK.lock() = Some(hook);
}

/// Take the hook out again. Test-only.
#[doc(hidden)]
pub fn __take_udp6_error_hook_for_test() -> Option<Udp6ErrorHook> {
    UDP6_ERROR_HOOK.lock().take()
}

/// Tell the socket that sent `udp`, a UDP header and what follows it, from the
/// first address of `flow` to the second, of the error `[type, code]`.
fn notify_udp6_error(
    net_ns_id: u64,
    rx: ErrorRx<[u8; 16]>,
    offender_ip: [u8; 16],
    [icmp_type, icmp_code]: [u8; 2],
    info: u32,
    flow: ([u8; 16], [u8; 16]),
    udp: &[u8],
) {
    let hook = *UDP6_ERROR_HOOK.lock();
    let (Some(hook), Some(ports)) = (hook, udp.get(..4)) else {
        return;
    };
    let (errno, fatal) = icmpv6_err_convert(icmp_type, icmp_code);
    hook(&Udp6IcmpError {
        net_ns_id,
        ifindex: rx.ifindex,
        offender_ip,
        local_ip: flow.0,
        local_port: u16::from_be_bytes([ports[0], ports[1]]),
        peer_ip: flow.1,
        peer_port: u16::from_be_bytes([ports[2], ports[3]]),
        icmp_type,
        icmp_code,
        info,
        errno,
        fatal,
        payload: udp.get(8..).unwrap_or_default().to_vec(),
        rx,
    });
}

/// The traffic class of the IPv6 packet `packet`.
fn class_of(packet: &[u8]) -> u8 {
    match packet {
        [first, second, ..] => first << 4 | second >> 4,
        _ => 0,
    }
}

/// `ip6_flowinfo`: the traffic class and the flow label.
fn flowinfo_of(packet: &[u8]) -> u32 {
    let word = packet.first_chunk::<4>();
    word.map_or(0, |word| u32::from_be_bytes(*word) & 0x0fff_ffff)
}

/// The address and the port of who sent a segment, those of whom it is for, and its
/// sequence number.
type Segment6 = (([u8; 16], u16), ([u8; 16], u16), u32);

/// Those of the segment that the ICMPv6 error `body` quotes, if it quotes one.
fn quoted_segment6(body: &[u8]) -> Option<Segment6> {
    let quoted = body.get(8..)?;
    let sent = Ipv6Header::decode(quoted).ok()?;
    let payload = &quoted[IPV6_HDR_LEN..];
    let l4 = skip_extension_headers(sent.next_header, payload)?;
    if l4.proto != NEXT_HEADER_TCP {
        return None;
    }
    let tcp = payload.get(l4.offset..l4.offset + 8)?;
    Some((
        (sent.src_ip, u16::from_be_bytes([tcp[0], tcp[1]])),
        (sent.dst_ip, u16::from_be_bytes([tcp[2], tcp[3]])),
        u32::from_be_bytes([tcp[4], tcp[5], tcp[6], tcp[7]]),
    ))
}

/// `icmpv6_notify`: tell the socket that sent the packet which the ICMPv6 error `body`
/// from `offender_ip` quotes, if that is a UDP datagram or a segment of the connection
/// `opening`, which is being opened, and the raw and ping sockets.
#[inline(never)]
fn notify_quoted6(
    net_ns_id: u64,
    offender_ip: [u8; 16],
    body: &[u8],
    mut rx: ErrorRx<[u8; 16]>,
    opening: Option<u32>,
) {
    let Some(quoted) = body.get(8..) else {
        return;
    };
    let Ok(sent) = Ipv6Header::decode(quoted) else {
        return;
    };
    let payload = &quoted[IPV6_HDR_LEN..];
    if sent.next_header == NEXT_HEADER_FRAGMENT
        && payload
            .get(2..4)
            .is_none_or(|word| u16::from_be_bytes([word[0], word[1]]) & 0xFFF8 != 0)
    {
        // Only a first fragment has the ports.
        return;
    }
    let Some(l4) = skip_extension_headers(sent.next_header, payload) else {
        return;
    };
    let Some(data) = payload.get(l4.offset..) else {
        return;
    };
    let info = u32::from_be_bytes([body[4], body[5], body[6], body[7]]);
    if matches!(
        body[0],
        ICMPV6_DESTINATION_UNREACHABLE | ICMPV6_TIME_EXCEEDED
    ) {
        rx.original_len = u16::from(body[4]) * 8;
    }
    if l4.proto == NEXT_HEADER_UDP {
        let headers = (IPV6_HDR_LEN + l4.offset + 8) as u16;
        notify_udp6_error(
            net_ns_id,
            ErrorRx { headers, ..rx },
            offender_ip,
            [body[0], body[1]],
            info,
            (sent.src_ip, sent.dst_ip),
            data,
        );
    }
    // "Checkin header including 8 bytes of inner protocol header."
    if data.len() >= 8 {
        let quoted = crate::icmp_err::Quoted {
            net_ns_id,
            offender: offender_ip,
            icmp_type: body[0],
            icmp_code: body[1],
            info,
            packet: quoted,
            transport: IPV6_HDR_LEN + l4.offset,
            protocol: l4.proto,
            local: sent.src_ip,
            peer: sent.dst_ip,
            rx,
        };
        if let Some(id) = opening {
            crate::icmp_err::tell_opening6(id, &quoted);
        }
        crate::icmp_err::tell6(&quoted);
    }
}

// ── Path MTU (`ip6_rt_update_pmtu`) ─────────────────────────────────

/// `fn(net_ns_id, local_ip, local_port, peer_ip, peer_port, ifindex) -> bool`:
/// whether a UDP socket of the userspace layer sends from the first endpoint
/// to the second (`__udp6_lib_lookup` in `__udp6_lib_err`).
pub type Udp6SocketHook = fn(u64, [u8; 16], u16, [u8; 16], u16, u32) -> bool;

static UDP6_SOCKET_HOOK: IrqSafeSpinLock<Option<Udp6SocketHook>> = IrqSafeSpinLock::new(None);

/// Install the userspace layer's socket lookup, which keeps the AF_INET6
/// port table this crate cannot see. Called once at boot.
pub fn install_udp6_socket_hook(hook: Udp6SocketHook) {
    *UDP6_SOCKET_HOOK.lock() = Some(hook);
}

/// Take the hook out again. Test-only.
#[doc(hidden)]
pub fn __take_udp6_socket_hook_for_test() -> Option<Udp6SocketHook> {
    UDP6_SOCKET_HOOK.lock().take()
}

/// The path MTU a Packet Too Big told us for `destination`, while it lasts,
/// and until when.
pub(crate) fn path_mtu_to(net_ns_id: u64, destination: &[u8; 16]) -> Option<(u32, u64)> {
    let key = (net_ns_id, *destination);
    let mut table = PMTU.lock();
    let learned = *table.get_mut(&key)?;
    if narf_scheduler::narf_time::monotonic_ns() < learned.expires_ns {
        return Some((learned.mtu, learned.expires_ns));
    }
    table.remove(&key);
    None
}

fn learned_path_mtu(net_ns_id: u64, destination: &[u8; 16]) -> Option<u32> {
    path_mtu_to(net_ns_id, destination).map(|(mtu, _)| mtu)
}

/// `icmpv6_notify` for a Packet Too Big: the quoted packet has to be one that
/// a UDP socket or a TCP connection here sent, or an ICMPv6 message, about which nobody
/// here is asked (`icmpv6_err`). Then its destination's path MTU is the one reported, if
/// that is smaller than before, for the next ten minutes.
#[inline(never)]
fn update_path_mtu(net_ns_id: u64, iface: &str, ifindex: u32, hop_limit: u8, body: &[u8]) {
    // ICMPv6 error body: type/code/checksum, 32-bit MTU, then the invoking
    // packet.
    let Some(quoted) = body.get(8..) else {
        return;
    };
    let Ok(sent) = Ipv6Header::decode(quoted) else {
        return;
    };
    let mtu = u32::from_be_bytes([body[4], body[5], body[6], body[7]]);
    // RFC 8201 §4: no path has a smaller MTU than IPv6 needs.
    if mtu < crate::pkt_ipv6::ICMPV6_MIN_MTU as u32 {
        return;
    }
    let payload = &quoted[IPV6_HDR_LEN..];
    if sent.next_header == NEXT_HEADER_FRAGMENT
        && payload
            .get(2..4)
            .is_none_or(|word| u16::from_be_bytes([word[0], word[1]]) & 0xFFF8 != 0)
    {
        // Only a first fragment has the ports.
        return;
    }
    let Some(l4) = skip_extension_headers(sent.next_header, payload) else {
        return;
    };
    // The ports; TCP's sequence number, or what tells ICMPv6 messages apart.
    let Some(head) = payload.get(l4.offset..l4.offset + 8) else {
        return;
    };
    let source_port = u16::from_be_bytes([head[0], head[1]]);
    let destination_port = u16::from_be_bytes([head[2], head[3]]);
    let icmp6 = l4.proto == NEXT_HEADER_ICMPV6;
    if !icmp6 && !crate::ipv6::addrs::is_local_in(net_ns_id, &sent.src_ip) {
        return;
    }
    let ours = match l4.proto {
        NEXT_HEADER_UDP => {
            let hook = *UDP6_SOCKET_HOOK.lock();
            crate::wireguard::device::owns_udp_port(net_ns_id, source_port)
                || hook.is_some_and(|sends| {
                    sends(
                        net_ns_id,
                        sent.src_ip,
                        source_port,
                        sent.dst_ip,
                        destination_port,
                        ifindex,
                    )
                })
        }
        NEXT_HEADER_TCP
            if crate::tcp::ip_fields::refuses_error6(
                net_ns_id,
                ifindex,
                (sent.src_ip, source_port),
                (sent.dst_ip, destination_port),
                hop_limit,
            ) =>
        {
            false
        }
        NEXT_HEADER_TCP => crate::tcp::core::packet_too_big6(
            (
                net_ns_id,
                sent.dst_ip,
                destination_port,
                sent.src_ip,
                source_port,
            ),
            ifindex,
            u32::from_be_bytes([head[4], head[5], head[6], head[7]]),
            mtu,
            narf_scheduler::narf_time::monotonic_ns().saturating_add(PMTU_EXPIRES_NS),
        ),
        _ => icmp6,
    };
    if !ours {
        return;
    }
    // `ip6_update_pmtu`.
    let flow = crate::ipv6::route::Flow6 {
        src: sent.src_ip,
        ..Default::default()
    };
    let route = crate::ipv6::route::lookup_flow_in(net_ns_id, &sent.dst_ip, Some(iface), &flow);
    let out = match route {
        crate::ipv6::route::NextHop::Direct(out)
        | crate::ipv6::route::NextHop::Gateway { iface: out, .. } => out,
        crate::ipv6::route::NextHop::Unreachable => return,
    };
    let Some(out) = crate::iface::lookup_in(net_ns_id, &out) else {
        return;
    };
    // `__ip6_rt_update_pmtu`: a route that locks its MTU is no exception.
    let route = crate::ipv6::route::packet_metrics_in(net_ns_id, &sent.dst_ip, &out.name, &flow);
    if mtu >= path_mtu_by(&out, &sent.dst_ip, &route) {
        return;
    }
    PMTU.lock().insert(
        (net_ns_id, sent.dst_ip),
        PathMtu {
            mtu,
            expires_ns: narf_scheduler::narf_time::monotonic_ns().saturating_add(PMTU_EXPIRES_NS),
        },
    );
    crate::ip_pmtu::changed();
}

/// `rt6_exceptions_update_pmtu`: the path MTUs of the destinations behind the device `iface`,
/// which sends `mtu` bytes now and not `mtu6` ([`crate::ipv6::route::mtu`]).
pub(crate) fn path_mtus_follow(net_ns_id: u64, iface: &str, mtu: u32, mtu6: u32) {
    use crate::ipv6::route::{lookup_flow_in, mtu::follows, NextHop};
    let known = path_mtus_behind(net_ns_id, None, usize::MAX);
    for (destination, _, _) in known
        .into_iter()
        .filter(|known| follows(known.1, mtu, mtu6))
    {
        let behind = match lookup_flow_in(net_ns_id, &destination, None, &Default::default()) {
            NextHop::Direct(out) | NextHop::Gateway { iface: out, .. } => out == iface,
            NextHop::Unreachable => false,
        };
        if behind {
            if let Some(known) = PMTU.lock().get_mut(&(net_ns_id, destination)) {
                known.mtu = mtu;
            }
        }
    }
}

/// The next `count` destinations in `net_ns_id` behind `last`, or the first ones,
/// whose path MTU is known, with it and when it is forgotten.
pub(crate) fn path_mtus_behind(
    net_ns_id: u64,
    last: Option<[u8; 16]>,
    count: usize,
) -> Vec<([u8; 16], u32, u64)> {
    let now = narf_scheduler::narf_time::monotonic_ns();
    PMTU.lock()
        .iter_behind(net_ns_id, last)
        .filter(|(_, known)| now < known.expires_ns)
        .take(count)
        .map(|(dst, known)| (*dst, known.mtu, known.expires_ns))
        .collect()
}

/// Forget the path MTU of `destination`.
#[doc(hidden)]
pub fn __forget_path_mtu_for_test(net_ns_id: u64, destination: [u8; 16]) {
    PMTU.lock().remove(&(net_ns_id, destination));
}

/// Destinations with a learned path MTU in `net_ns_id`.
#[cfg(any(test, feature = "kernel-test"))]
pub(crate) fn path_mtus_held_in(net_ns_id: u64) -> usize {
    PMTU.lock().held_in(net_ns_id)
}

/// Compute the IPv6 + ICMPv6 pseudo checksum the caller will stamp
/// into bytes 2..4 of the ICMPv6 body. Re-export for tests.
pub fn icmp6_checksum(src: [u8; 16], dst: [u8; 16], body: &[u8]) -> u16 {
    pseudo_checksum(src, dst, NEXT_HEADER_ICMPV6, body)
}

/// IP-checksum thin wrapper so callers building extension-header
/// buffers can validate their work without pulling `pkt`.
pub fn raw_checksum(buf: &[u8]) -> u16 {
    ip_checksum(buf)
}

#[doc(hidden)]
pub fn __reset_for_test() {
    FRAGS.lock().clear();
    PMTU.lock().clear();
    let gone = PENDING6.lock().remove_where(|_| true);
    drop(gone);
    ICMP6_ERROR_RATE_LIMIT.__reset_for_test();
}
