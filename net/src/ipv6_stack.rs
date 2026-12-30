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
use alloc::borrow::Cow;
use alloc::boxed::Box;
use alloc::string::String;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU32, Ordering};
use narf_lib::tcb_map::TcbChunks;

use narf_lib::sync::IrqSafeSpinLock;
use narf_lib::sysctl::ipv6::{device_in, Key};
use narf_lib::sysctl::ipv6_net::{self as net6, NetKey};
use narf_lib::sysctl::neigh6;

use crate::arp_cache::{NeighCont, PendingTable};
use crate::icmp_probe;
use crate::ipv6::exthdrs::{self, Chain, Step};
use crate::ipv6::mib::{self, Icmp6, Ip6, Udp6};
use crate::ipv6::{anycast, flowlabel, icmp6_sock, icmp_ext, icmp_limit, mcast, mld, ndp, slaac};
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

const IPPROTO_ESP: u8 = 50;
const IPPROTO_AH: u8 = 51;
const IPPROTO_COMP: u8 = 108;

use crate::icmp_err::ErrorRx;
use crate::ipv6::tx_headers::{flowinfo, TxHeaders};
use crate::rx_headers::RxHeadersScope;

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
    /// How long after that it may take (`net.ipv6.ip6frag_time`).
    lives_ns: u64,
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
    age: (u64, u64),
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
    /// The reassemblies in the order they time out in: by that time, and by the order
    /// they started in.
    by_age: TcbMap<(u64, u64), FragKey>,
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

/// `net.ipv6.ip6frag_high_thresh`: a namespace whose reassemblies use more memory than
/// this takes no further fragment until some of them complete or time out.
fn frag_high_thresh(net_ns_id: u64) -> usize {
    usize::try_from(net6::get(net_ns_id, NetKey::FragHighThresh)).unwrap_or(0)
}

/// A learned path MTU (`rt6_do_update_pmtu`).
#[derive(Copy, Clone, Debug)]
struct PathMtu {
    mtu: u32,
    expires_ns: u64,
}

/// Path MTUs below the interface's, by namespace and destination.
static PMTU: IrqSafeSpinLock<crate::ipv6::exception::ExceptionTable<PathMtu>> =
    IrqSafeSpinLock::new(crate::ipv6::exception::ExceptionTable::new());

/// When a path MTU that is learned now is forgotten, and the path tried with the
/// interface's again (RFC 8201 §5.3): after `net.ipv6.route.mtu_expires`.
fn pmtu_expires_at(net_ns_id: u64) -> u64 {
    let lives_ns = net6::seconds_ns(net_ns_id, NetKey::RouteMtuExpires);
    narf_scheduler::narf_time::monotonic_ns().saturating_add(lives_ns)
}

static NEXT_FRAGMENT_ID: AtomicU32 = AtomicU32::new(1);

/// RFC 8200 §4.5: reassembly not complete within 60 seconds of the
/// first-arriving fragment must be abandoned. What `net.ipv6.ip6frag_time` starts at.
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
    // The rest of its datagram goes with it.
    if end > usize::from(u16::MAX) || (more && payload.len() % 8 != 0) {
        let gone = FRAGS
            .lock()
            .get_mut(&net_ns_id)
            .and_then(|frags| frags.remove(&key));
        drop(gone);
        mib::of(net_ns_id, fragment.iface).ip(Ip6::ReasmFails, 1);
        return (None, Vec::new());
    }

    let mut expired = TcbChunks::new();
    let mut started = None;
    let high_thresh = frag_high_thresh(net_ns_id);
    let lives_ns = net6::seconds_ns(net_ns_id, NetKey::FragTime);
    let done = {
        let mut all = FRAGS.lock();
        let frags = all.entry(net_ns_id).or_default();
        // Abandon reassemblies that outlived their window; the timer
        // ([`expire_reassemblies`]) does the same when no fragment comes.
        frags.expire(
            net_ns_id,
            |b| now_ns.saturating_sub(b.first_ns) >= b.lives_ns,
            &mut expired,
        );
        // `inet_frag_find`: over the threshold nothing is looked up or
        // created.
        if frags.mem > high_thresh {
            Err(None)
        } else {
            if let crate::tcb_map::Entry::Vacant(slot) = frags.queues.entry(key) {
                let deadline_ns =
                    narf_scheduler::narf_time::monotonic_ns().saturating_add(lives_ns);
                started = Some(deadline_ns);
                let age = (now_ns.saturating_add(lives_ns), frags.next_age);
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
                    lives_ns,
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
    let done = match done {
        Ok(None) => None,
        Ok(Some(buf)) => {
            let whole = crate::ip_fragment::assemble(&[], &buf.runs, buf.len);
            if whole.is_none() {
                mib::of(net_ns_id, fragment.iface).ip(Ip6::ReasmFails, 1);
            }
            whole.map(|whole| ((buf.nh, whole, !buf.csum_none), buf.of_first))
        }
        Err(more) => {
            let counters = mib::of(net_ns_id, fragment.iface);
            counters.ip(Ip6::ReasmFails, 1);
            if let Some(more) = more {
                counters.ip(more, 1);
            }
            None
        }
    };
    (done, expired.into_iter().collect())
}

/// `ip6_frag_queue`: enter `fragment`, the bytes `offset..end` of the
/// datagram `key`, and take the datagram when that completes it. The error is what a
/// datagram counts that is given up beside [`Ip6::ReasmFails`], if anything.
fn queue_fragment(
    frags: &mut Frags6,
    key: &FragKey,
    fragment: &Fragment6<'_>,
    nh: u8,
    offset: usize,
    end: usize,
    more: bool,
) -> Result<Option<FragBuf>, Option<Ip6>> {
    let Some(buf) = frags.queues.get_mut(key) else {
        return Err(None);
    };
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
        return Err(None);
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
        crate::ip_fragment::Insert::Dup | crate::ip_fragment::Insert::NoMemory => return Ok(None),
        // RFC 5722 / RFC 8200 §4.5: overlapping fragments abandon the whole
        // reassembly, and so do those of one datagram that came through
        // different SAs.
        crate::ip_fragment::Insert::Overlap | crate::ip_fragment::Insert::MixedSecPath => {
            frags.remove(key);
            return Err(Some(Ip6::ReasmOverlaps));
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
        return Ok(None);
    }
    frags.remove(key).map(Some).ok_or(None)
}

/// `ip6_frag_expire`: abandon every reassembly that has not completed in time and
/// tell its sender. Returns when the next one is due.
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
/// it or its MTU is too small for IPv6. The sender is not told.
pub(crate) fn is_discarded(iface: &crate::iface::NetIfaceSnapshot) -> bool {
    let discarded = crate::ipv6::conf::drops_all(iface.net_ns_id, &iface.name);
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
    /// `IPV6_ADDR_PREFERENCES` of the socket, for a source that the route chooses
    /// ([`crate::ipv6::addrs::source_preferring`]).
    pub prefs: u32,
    /// The hop limit is that of the device instead of the one that was given
    /// (`ip6_sk_dst_hoplimit` without `IPV6_UNICAST_HOPS`).
    pub device_hop_limit: bool,
    /// Whether the datagram is given a flow label, if its headers name none.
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
    let most = (
        neigh6::count(net_ns_id, iface, neigh6::Var::UnresQlenBytes) as usize,
        neigh6::ND.threshold(net_ns_id, neigh6::Gc::Thresh3),
    );
    // What leaves is freed once the lock is.
    let queued = PENDING6.lock().push_within(most, key, len, packet);
    let discarded = queued.as_ref().map_or(0, |dropped| dropped.len());
    if discarded != 0 {
        let stat = narf_lib::sysctl::neigh::Stat::UnresDiscards;
        neigh6::ND.add_stat(net_ns_id, stat, discarded);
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
    let room = crate::packet_memory::zeroed(udp_len);
    let mut udp = room.ok_or(Udp6SendError::DeviceFailure)?;
    udp[..2].copy_from_slice(&source_port.to_be_bytes());
    udp[2..4].copy_from_slice(&destination_port.to_be_bytes());
    udp[4..6].copy_from_slice(&(udp_len as u16).to_be_bytes());
    udp[UDP_HDR_LEN..].copy_from_slice(payload);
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
        label: headers.flow_label & flowlabel::MASK,
        proto: NEXT_HEADER_UDP,
        sport: source_port,
        dport: destination_port,
        prefs: tx.prefs,
        ..Default::default()
    };
    let next_hop =
        crate::ipv6::route::find_in(net_ns_id, &destination, scoped_iface.as_deref(), &flow)
            .map_err(|why| {
                if why.is_none() {
                    mib::no_route(net_ns_id);
                }
                why.map_or(Udp6SendError::NetworkUnreachable, Udp6SendError::Refused)
            })?;
    let (iface_name, neighbor_ip) = match next_hop {
        crate::ipv6::route::NextHop::Direct(iface) => (iface, destination),
        crate::ipv6::route::NextHop::Gateway { iface, gateway } => (iface, gateway),
        crate::ipv6::route::NextHop::Unreachable => {
            mib::no_route(net_ns_id);
            return Err(Udp6SendError::NetworkUnreachable);
        }
    };
    let iface =
        crate::iface::lookup_in(net_ns_id, &iface_name).ok_or(Udp6SendError::NetworkUnreachable)?;
    let source = match source {
        Some(addr) if addr != [0; 16] => addr,
        _ => crate::ipv6::route::source_in(net_ns_id, &destination, &iface_name, &flow)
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
    let build = |data: &[u8]| {
        let built = build_udp_segment(source, last, source_port, destination_port, data);
        built.inspect_err(|why| {
            // `__ip6_append_data`.
            if *why == Udp6SendError::DeviceFailure {
                mib::of(net_ns_id, &iface.name).ip(Ip6::OutDiscards, 1);
            }
        })
    };
    let mut udps = Vec::new();
    if segment && !whole {
        for chunk in crate::udp_gso::segment_payload(payload, usize::from(tx.gso_size)) {
            udps.push(build(chunk)?);
        }
    } else {
        let mut udp = build(payload)?;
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
    let named = flowinfo(traffic_class, headers.flow_label);
    let ends = (&source, &destination);
    let ports = (source_port, destination_port);
    let labelled = flowlabel::complete(
        net_ns_id,
        named,
        tx.auto_label,
        ends,
        NEXT_HEADER_UDP,
        ports,
    );
    let mut headers = headers.clone();
    headers.flow_label = labelled & flowlabel::MASK;
    let headers = &headers;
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
        // `__ip6_make_skb`, `ip6_send_skb`.
        let counters = mib::of(net_ns_id, &iface.name);
        counters.ip(Ip6::OutRequests, 1);
        counters.ip(Ip6::OutDiscards, 1);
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
        )
        .inspect_err(|why| {
            if *why == Udp6SendError::DeviceFailure {
                mib::of(net_ns_id, &iface.name).ip(Ip6::OutDiscards, 1);
            }
        })?;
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

/// The flow label of a datagram from `source` to `destination`, with their ports
/// (`ip6_make_flowlabel`).
pub fn udp_flow_label(
    net_ns_id: u64,
    auto: flowlabel::Auto,
    source: (&[u8; 16], u16),
    destination: (&[u8; 16], u16),
) -> u32 {
    let ends = (source.0, destination.0);
    let ports = (source.1, destination.1);
    flowlabel::complete(net_ns_id, 0, auto, ends, NEXT_HEADER_UDP, ports)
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
    let to_group = destination[0] == 0xff;
    let len = IPV6_HDR_LEN + headers.len() + 8 + payload.len();
    let count = |passed: Option<bool>| match passed {
        Some(received) if to_group => {
            let device = crate::iface::name_of_in(net_ns_id, ifindex);
            mib::group_copy(net_ns_id, &device, len, traffic_class, received);
        }
        None if to_group => {}
        _ => mib::within_host(net_ns_id, &destination, (1, len), traffic_class, passed),
    };
    if !crate::netfilter::filter::meets_ipv6(net_ns_id) {
        count(Some(true));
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
    let passed = passes_loopback(net_ns_id, &device, &packet);
    count(passed);
    passed.ok_or(Udp6SendError::NotPermitted)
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
    let count = |passed| {
        let whole = (1, IPV6_HDR_LEN + headers.len() + body.len());
        mib::within_host(net_ns_id, &address, whole, traffic_class, passed);
    };
    if !crate::netfilter::filter::meets_ipv6(net_ns_id) {
        count(Some(true));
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
    let passed = passes_loopback(net_ns_id, "lo", &packet);
    count(passed);
    passed.ok_or(Icmp6SendError::NotPermitted)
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
    let counters = mib::of(iface.net_ns_id, &iface.name);
    let send = || {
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
    };
    // `udp_v6_send_skb`.
    let sent = send();
    match sent {
        Ok(()) => counters.udp(Udp6::OutDatagrams),
        Err(Udp6SendError::DeviceFailure) => counters.udp(Udp6::SndbufErrors),
        Err(_) => {}
    }
    sent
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
        ndp::Resolution::AskPrograms => {
            crate::netlink_route::ask_programs(net_ns_id, iface_name, &target);
        }
        ndp::Resolution::Refused => {
            drop_pending6(net_ns_id, String::from(iface_name), target);
        }
        // It answered since the caller looked: send what was queued.
        ndp::Resolution::Known(mac) => neighbor_resolved(net_ns_id, iface_name, target, mac),
        ndp::Resolution::UnderWay => {}
    }
}

/// `ndisc_solicit`: send the solicitation a neighbour is due, to its known
/// address or to its solicited-node group, or ask programs for it.
pub(crate) fn send_neigh_probe(probe: &ndp::NeighProbe) {
    if probe.programs {
        crate::netlink_route::ask_programs(probe.net_ns_id, &probe.iface, &probe.target);
        return;
    }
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

/// Transmit the answer to a solicitation (RFC 4861 §7.2.4), if there is one. Where the
/// solicitation had a Source LL Address option the link-layer destination is known and the
/// answer goes straight to it. Otherwise the transmit path resolves it via the neighbor
/// cache (queueing and soliciting on a miss), or maps it for a multicast destination (that
/// of a DAD probe goes to ff02::1).
pub(crate) fn send_neighbour_answer(net_ns_id: u64, iface: &str, answer: ndp::NdRxResult) {
    let ndp::NdRxResult::SendBody {
        body,
        src_ip,
        dst_ip,
        dst_mac,
    } = answer
    else {
        return;
    };
    let Some(mac) = dst_mac else {
        let _ = send_icmp6_in(net_ns_id, iface, src_ip, dst_ip, &body, ICMPV6_ND_HOP_LIMIT);
        return;
    };
    if let Some(dev) = crate::iface::lookup_in(net_ns_id, iface) {
        let _ = emit_icmp6_frame(&dev, mac, src_ip, dst_ip, ICMPV6_ND_HOP_LIMIT, &body);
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

/// `mld_sendpack`, `igmp6_send`: tell those on the link of the device, or ask them, about
/// groups. The Router Alert option has every router look at the message.
pub(crate) fn send_mld(net_ns_id: u64, name: &str, to: [u8; 16], message: &[u8]) {
    const ROUTER_ALERT: [u8; 8] = [NEXT_HEADER_ICMPV6, 0, 5, 2, 0, 0, 1, 0];
    const HOP_LIMIT: u8 = 1;
    const TC_PRIO_CONTROL: u32 = 7;
    let Some(iface) = crate::iface::lookup_in(net_ns_id, name) else {
        return;
    };
    // The unspecified address where none of the link is in use yet (RFC 3590).
    let source = crate::ipv6::addrs::link_local_of(net_ns_id, name).unwrap_or([0; 16]);
    let mut body = ROUTER_ALERT.to_vec();
    body.extend_from_slice(message);
    let sum = pseudo_checksum(source, to, NEXT_HEADER_ICMPV6, message);
    body[ROUTER_ALERT.len() + 2..][..2].copy_from_slice(&sum.to_be_bytes());
    let counters = mib::of(net_ns_id, name);
    let packet = || {
        let nothing_else = TxHeaders::default();
        nothing_else.whole(&source, &to, NEXT_HEADER_HBH, HOP_LIMIT, 0, &body)
    };
    if !iface.link_up || !passes_out(&iface, packet) {
        counters.ip(Ip6::OutRequests, 1);
        counters.ip(Ip6::OutDiscards, 1);
        return;
    }
    let info = crate::iface::TxSkbInfo {
        priority: TC_PRIO_CONTROL,
        ..Default::default()
    };
    let spec = Ipv6FrameSpec {
        src_mac: iface.mac,
        dst_mac: crate::ipv6::addrs::multicast_mac(&to),
        src_ip: source,
        dst_ip: to,
        next_header: NEXT_HEADER_HBH,
        hop_limit: HOP_LIMIT,
        body: &body,
    };
    let sent = crate::xfrm::active()
        && crate::xfrm::output::local_out6(
            net_ns_id,
            &source,
            &to,
            NEXT_HEADER_HBH,
            HOP_LIMIT,
            0,
            &body,
            iface.mtu,
        );
    if sent || xmit_ipv6_tstamped(&iface, spec, 0, crate::TxMeta::plain(), info, None).is_ok() {
        counters.icmp_message(message.first().copied().unwrap_or(0), true);
    } else {
        counters.ip(Ip6::OutDiscards, 1);
    }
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
//   `crate::icmp_limit`, applied by `send_icmp6_error_in`),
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

/// `ip6_nd_hdr`: neighbour discovery has the traffic class that the device is set to
/// (`net.ipv6.conf.<dev>.ndisc_tclass`), other messages of the kernel have none. Those and
/// the ones about groups (`ip6_mc_hdr`) have no flow label either.
fn kernel_flowinfo(net_ns_id: u64, iface: &str, body: &[u8]) -> (u32, flowlabel::Auto) {
    match body.first() {
        Some(ICMPV6_ROUTER_SOLICITATION..=ICMPV6_REDIRECT) => {
            let tclass = device_in(net_ns_id, iface, Key::NdiscTclass);
            (u32::from(tclass as u8) << 20, flowlabel::Auto::Never)
        }
        Some(130..=132 | 143) => (0, flowlabel::Auto::Never),
        _ => (0, flowlabel::Auto::Host),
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
    let (named, auto) = kernel_flowinfo(iface.net_ns_id, &iface.name, body);
    let ends = (&src_ip, &dst_ip);
    let net_ns_id = iface.net_ns_id;
    let protocol = NEXT_HEADER_ICMPV6;
    let labelled = flowlabel::complete(net_ns_id, named, auto, ends, protocol, (0, 0));
    let headers = TxHeaders {
        flow_label: labelled & flowlabel::MASK,
        ..Default::default()
    };
    let fields = (hop_limit, (labelled >> 20) as u8);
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
    .inspect_err(|why| {
        if *why == Icmp6SendError::DeviceFailure {
            icmp6_discarded(iface, true, &body);
        }
    })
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
    let Some(mut body) = crate::packet_memory::copy_of(body) else {
        icmp6_discarded(iface, stamps, body);
        return Err(Icmp6SendError::DeviceFailure);
    };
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
        let counters = mib::of(iface.net_ns_id, &iface.name);
        counters.ip(Ip6::OutRequests, 1);
        if protocol == NEXT_HEADER_ICMPV6 && !is_ndisc(stamps, &body) {
            counters.icmp_message(body.first().copied().unwrap_or(0), true);
        }
        icmp6_discarded(iface, stamps, &body);
        return Err(Icmp6SendError::NotPermitted);
    }
    Ok(body)
}

/// Whether the message `body` is one of the kernel's own for neighbour discovery, for which
/// `ndisc_send_skb` counts less: a raw socket's are not (`stamps` is off).
fn is_ndisc(stamps: bool, body: &[u8]) -> bool {
    /// From a router solicitation to a redirect.
    const NDISC: core::ops::RangeInclusive<u8> = 133..=137;
    stamps && body.first().is_some_and(|kind| NDISC.contains(kind))
}

/// `ip6_send_skb`: the message `body` does not get out of `iface`.
fn icmp6_discarded(iface: &crate::iface::NetIfaceSnapshot, stamps: bool, body: &[u8]) {
    if !is_ndisc(stamps, body) {
        mib::of(iface.net_ns_id, &iface.name).ip(Ip6::OutDiscards, 1);
    }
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
    /// The traffic class (8 bits) of its packets, and their flow label (20 bits) where the
    /// headers that go with the message name none.
    pub flowinfo: u32,
    /// Whether they are given a flow label, if that is 0.
    pub auto_label: flowlabel::Auto,
    /// `IPV6_MTU`: the longest packet that the socket sends, 0 for any.
    pub frag_size: u32,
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
            flowinfo: u32::from(by.tos) << 20,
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
    let (flowinfo, auto_label) = kernel_flowinfo(net_ns_id, iface_name, body);
    let tx = Icmp6TxOpts {
        flowinfo,
        auto_label,
        ..Default::default()
    };
    send_icmp6_prio_in(
        net_ns_id, iface_name, src_ip, dst_ip, body, hop_limit, 0, tx,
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
    let protocol = tx.protocol.unwrap_or(NEXT_HEADER_ICMPV6);
    let named = match headers.flow_label & flowlabel::MASK {
        0 => tx.flowinfo,
        own => (tx.flowinfo & !flowlabel::MASK) | own,
    };
    let ends = (&src_ip, &first_hop);
    let labelled = flowlabel::complete(net_ns_id, named, tx.auto_label, ends, protocol, (0, 0));
    let fields = (hop_limit, (labelled >> 20) as u8);
    let mut headers = headers.clone();
    headers.flow_label = labelled & flowlabel::MASK;
    // Before the neighbour is looked up, as in `send_udp_tstamped`.
    let body = icmp6_out(&iface, src_ip, dst_ip, fields, &headers, tx.protocol, body)?;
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
            traffic_class: fields.1,
            headers,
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
        &headers,
        protocol,
        &body,
        tx.mtu(),
        priority,
        tstamp.as_ref(),
    )
    .inspect_err(|why| {
        if *why == Icmp6SendError::DeviceFailure {
            icmp6_discarded(&iface, tx.protocol.is_none(), &body);
        }
    })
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
    let flow = crate::ipv6::route::Flow6 {
        proto: NEXT_HEADER_ICMPV6,
        ..Default::default()
    };
    let source = crate::ipv6::route::source_in(net_ns_id, &dst, iface_name, &flow)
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

    /// The message's ICMPv6 type.
    fn icmp_type(self) -> u8 {
        match self {
            Self::DestinationUnreachable(_) => ICMPV6_DESTINATION_UNREACHABLE,
            Self::PacketTooBig(_) => ICMPV6_PACKET_TOO_BIG,
            Self::TimeExceeded(_) => ICMPV6_TIME_EXCEEDED,
            Self::ParameterProblem(..) => ICMPV6_PARAMETER_PROBLEM,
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

/// Originate an ICMPv6 error message for `invoking` (RFC 4443 §3).
/// `src_ip` is this node's address the error is sent from (the
/// address the invoking packet was destined to); the error's
/// destination is copied from the invoking packet's source (RFC 4443
/// §3, "Destination Address"). The invoking packet is quoted up to
/// the minimum-IPv6-MTU bound (RFC 4443 §2.4(c)) and the §2.4(e)
/// suppression rules are applied — a suppressed error returns
/// `ErrorSuppressed` and sends nothing. The §2.4(f) token buckets
/// ([`icmp_limit::allows`]) are then consulted: an exhausted one returns `RateLimited` and sends nothing, so the §2.4(e)/(f)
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
    send_marked_error(net_ns_id, iface_name, src_ip, kind, invoking, 0)
}

/// `IP6_REPLY_MARK`: what the host answers a packet with the mark `mark` has that mark too
/// if `net.ipv6.fwmark_reflect` says so.
fn reply_mark(net_ns_id: u64, mark: u32) -> u32 {
    if mark != 0 && net6::is_on(net_ns_id, NetKey::FwmarkReflect) {
        mark
    } else {
        0
    }
}

/// `icmp6_send`: the source of an error to `sender` about a packet that came in on `iface`
/// and was for another host: the best one by that device. It is `::`, which leaves the
/// choice to the route of the error, where the route to the sender prefers a source
/// (`icmpv6_rt_has_prefsrc`) or the device has none for it.
pub(crate) fn error_source(net_ns_id: u64, iface: &str, sender: &[u8; 16]) -> [u8; 16] {
    let flow = crate::ipv6::route::Flow6 {
        proto: NEXT_HEADER_ICMPV6,
        ..Default::default()
    };
    if crate::ipv6::route::preferred_source_in(net_ns_id, sender, None, &flow).is_some() {
        return [0; 16];
    }
    crate::ipv6::addrs::source_for(net_ns_id, iface, sender).unwrap_or_default()
}

/// `icmpv6_route_lookup`: the device that an error from `source` about `invoking`, which came
/// in on `iface`, leaves by to `destination`, its first hop, and its source: with `::` the
/// one that the route says (`ip6_route_get_saddr`). To an address of the link alone it goes
/// back where the packet came from. `None` without a route, which is counted, if a rule wants
/// no such packets, or if there is no source.
fn error_way(
    net_ns_id: u64,
    iface: &str,
    (source, destination): (&[u8; 16], &[u8; 16]),
    invoking: &[u8],
    by: crate::route::RouteBy,
) -> Option<(String, Option<[u8; 16]>, [u8; 16])> {
    use crate::ipv6::route::{find_in, source_in, Flow6, NextHop};
    let given = Some(*source).filter(|source| *source != [0; 16]);
    if is_link_local(destination) || crate::ipv6::addrs::is_local_in(net_ns_id, destination) {
        let own = || crate::ipv6::addrs::source_for(net_ns_id, iface, destination);
        return Some((String::from(iface), None, given.or_else(own)?));
    }
    let flow = Flow6 {
        by,
        src: *source,
        proto: NEXT_HEADER_ICMPV6,
        packet: Some(invoking),
        ..Default::default()
    };
    let (out, nexthop) = match find_in(net_ns_id, destination, None, &flow) {
        Ok(NextHop::Direct(out)) => (out, *destination),
        Ok(NextHop::Gateway { iface, gateway }) => (iface, gateway),
        Ok(NextHop::Unreachable) | Err(None) => {
            mib::no_route(net_ns_id);
            return None;
        }
        Err(Some(_)) => return None,
    };
    let source = given.or_else(|| source_in(net_ns_id, destination, &out, &flow))?;
    Some((out, Some(nexthop), source))
}

/// [`send_icmp6_error_in`] about a packet that had the mark `mark` (`icmp6_send`), from
/// `src_ip`, or from the one that the route says if that is `::`.
pub(crate) fn send_marked_error(
    net_ns_id: u64,
    iface_name: &str,
    src_ip: [u8; 16],
    kind: Icmp6ErrorKind,
    invoking: &[u8],
    mark: u32,
) -> Result<(), Icmp6SendError> {
    if !error_may_originate(kind, invoking) {
        return Err(Icmp6SendError::ErrorSuppressed);
    }
    // §3: the error's destination is the invoking packet's source.
    let dst_ip: [u8; 16] = invoking[8..24].try_into().unwrap();
    // §2.4(e.6): nor for one whose source may be more than one node.
    if !icmp_limit::may_hear_errors(net_ns_id, iface_name, &dst_ip) {
        return Err(Icmp6SendError::ErrorSuppressed);
    }
    // RFC 4443 §2.4(f): limit the rate of originated errors, after the
    // §2.4(e) suppression rules so a suppressed error never burns a token,
    // and before any frame is built or queued so a limited error costs
    // nothing.
    if !icmp_limit::allows(net_ns_id, iface_name, kind.icmp_type(), &dst_ip) {
        return Err(Icmp6SendError::RateLimited);
    }
    let body = kind.body(invoking);
    let body = icmp_ext::append(net_ns_id, iface_name, &body, invoking).unwrap_or(body);
    let by = crate::route::RouteBy {
        mark: reply_mark(net_ns_id, mark),
        ..Default::default()
    };
    let way = error_way(net_ns_id, iface_name, (&src_ip, &dst_ip), invoking, by);
    let (out, nexthop, src_ip) = way.ok_or(Icmp6SendError::NetworkUnreachable)?;
    let tx = Icmp6TxOpts {
        by,
        nexthop,
        ..Default::default()
    };
    let hop_limit = icmp6_hop_limit(net_ns_id, &out, &src_ip, &dst_ip);
    let sent = send_icmp6_prio_in(net_ns_id, &out, src_ip, dst_ip, &body, hop_limit, 0, tx);
    if sent == Err(Icmp6SendError::MessageTooLong) {
        mib::of(net_ns_id, iface_name).icmp(Icmp6::OutErrors);
    }
    sent
}

/// `icmpv6_send` about `packet`, whole as it came in on `iface` in a frame to `l2_dst`: from
/// the address that it was sent to, if that is one of this host, an anycast one too, else
/// from the best one. `mark` is what the hooks left the packet with.
pub(crate) fn answer_error(
    net_ns_id: u64,
    iface: &str,
    l2_dst: L2Dst,
    kind: Icmp6ErrorKind,
    packet: &[u8],
    mark: u32,
) {
    if l2_dst == L2Dst::Multicast && !kind.allows_multicast_dst() {
        return;
    }
    let Ok(ip) = Ipv6Header::decode(packet) else {
        return;
    };
    let to = &ip.dst_ip;
    let ours = crate::ipv6::addrs::is_local_in(net_ns_id, to);
    let source = if ours || anycast::is_for(net_ns_id, iface, to) {
        ip.dst_ip
    } else {
        error_source(net_ns_id, iface, &ip.src_ip)
    };
    let _ = send_marked_error(net_ns_id, iface, source, kind, packet, mark);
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

/// [`rx_frame_csum`] for one that came in a frame to `l2_dst`.
pub(crate) fn rx_frame_to(
    net_ns_id: u64,
    iface: &str,
    frame_after_eth: &[u8],
    l2_dst: L2Dst,
    csum_unnecessary: bool,
) -> bool {
    rx_frame_l2_at_csum(
        net_ns_id,
        iface,
        None,
        frame_after_eth,
        l2_dst,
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
    if crate::ipv6::conf::drops_all(net_ns_id, iface) {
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
    let whole = &frame_after_eth[..IPV6_HDR_LEN + ip.payload_length as usize];
    let Some(packet) = exthdrs::hop_by_hop(net_ns_id, iface, whole, l2_dst) else {
        return false;
    };
    local_input(Received {
        net_ns_id,
        iface,
        hooks_at,
        points: &HOOKS_IN,
        packet,
        l2_dst,
        now_ns,
        csum_unnecessary,
    })
}

/// A packet for this host.
struct Received<'a> {
    net_ns_id: u64,
    iface: &'a str,
    /// As in [`rx_frame_l2_at_csum`].
    hooks_at: Option<(u64, &'a str)>,
    /// The hooks that it has yet to meet.
    points: &'a [crate::netfilter::HookPoint],
    /// It, without what the link may have padded it with.
    packet: Cow<'a, [u8]>,
    l2_dst: L2Dst,
    now_ns: u64,
    csum_unnecessary: bool,
}

/// `ip6_input` for `packet`, a whole one that was on its way to another host and is for
/// this one after all.
pub(crate) fn input(net_ns_id: u64, iface: &str, packet: &[u8]) -> bool {
    local_input(Received {
        net_ns_id,
        iface,
        hooks_at: None,
        points: &[crate::netfilter::HookPoint::LocalIn],
        packet: Cow::Borrowed(packet),
        l2_dst: L2Dst::Unicast,
        now_ns: narf_scheduler::narf_time::monotonic_ns(),
        csum_unnecessary: false,
    })
}

/// `ip6_input`, `ip6_protocol_deliver_rcu`: the headers of a packet are looked at one after
/// another, until one is for a protocol above IPv6.
fn local_input(received: Received<'_>) -> bool {
    let Received {
        net_ns_id,
        iface,
        hooks_at,
        points,
        packet,
        l2_dst,
        now_ns,
        mut csum_unnecessary,
    } = received;
    let (hooks_ns, hooks_dev) = hooks_at.unwrap_or((net_ns_id, iface));
    let (mut fragmented, mut frag_max) = (false, 0);
    let mut chain = Chain::new(net_ns_id, iface, packet, l2_dst);
    // [`exthdrs::hop_by_hop`] has looked at the options for every hop. Those that a datagram
    // of fragments begins with are none, as they are not right behind the IPv6 header.
    let has_options = chain.next_header() == NEXT_HEADER_HBH;
    // The chains see fragments, unless connections are tracked: then they see
    // the datagram once it is whole (`ipv6_defrag`).
    if crate::netfilter::filter::tracks_ipv6(hooks_ns) {
        if let Some(place) = exthdrs::fragment_header(&chain.packet) {
            (chain.nhoff, chain.at) = place;
            match reassemble(&mut chain, now_ns, csum_unnecessary) {
                Ok(done) => ((csum_unnecessary, frag_max), fragmented) = (done, true),
                Err(taken) => return taken,
            }
            (chain.nhoff, chain.at) = (6, IPV6_HDR_LEN);
        }
    }
    let passed = crate::netfilter::ipv6_hooks(
        hooks_ns,
        points,
        hooks_dev,
        "",
        &chain.packet,
        csum_unnecessary,
        None,
    );
    let Some(passed) = passed else {
        return false;
    };
    chain.mark = passed.mark;
    // `ip6_mc_input`: a packet for a group that the device is not in is nobody's.
    let to = chain.dst();
    if to[0] == 0xff && mcast::is_member(net_ns_id, iface, &to, None) == Some(false) {
        return false;
    }
    if hooks_at.is_some() {
        crate::ipvlan::nf_input(iface, chain.packet.len());
    }
    if has_options {
        let len = (usize::from(chain.packet[IPV6_HDR_LEN + 1]) + 1) * 8;
        chain.pass(len);
    }
    loop {
        let step = match chain.next_header() {
            NEXT_HEADER_DESTINATION_OPTIONS => chain.destination_options(),
            NEXT_HEADER_ROUTING => chain.routing(),
            // `IP6SKB_FRAGMENTED`: a packet is one of fragments once.
            NEXT_HEADER_FRAGMENT if fragmented => {
                mib::of(net_ns_id, iface).ip(Ip6::InHdrErrors, 1);
                let at = chain.at as u32;
                chain.tell(Icmp6ErrorKind::ParameterProblem(exthdrs::HEADER_FIELD, at));
                return false;
            }
            // A whole packet with a Fragment header, which stays: an error about what is
            // behind it is to point there in the packet as it was sent.
            NEXT_HEADER_FRAGMENT if exthdrs::is_whole(&chain.packet, chain.at) => {
                let counters = mib::of(net_ns_id, iface);
                counters.ip(Ip6::ReasmReqds, 1);
                counters.ip(Ip6::ReasmOKs, 1);
                chain.pass(8);
                fragmented = true;
                frag_max = chain.packet.len() as u32;
                Step::Next
            }
            NEXT_HEADER_FRAGMENT => match reassemble(&mut chain, now_ns, csum_unnecessary) {
                Ok(done) => {
                    ((csum_unnecessary, frag_max), fragmented) = (done, true);
                    Step::Next
                }
                Err(taken) => return taken,
            },
            _ => break,
        };
        if step == Step::Done {
            return true;
        }
    }
    let sec_path = chain.sec_path.take();
    let ctx = Icmp6ErrorCtx {
        invoking: &chain.packet,
        l2_dst,
        csum_unnecessary,
        fragmented,
        frag_max,
        care_of: chain.care_of,
        nhoff: chain.nhoff,
        mark: chain.mark,
    };
    Chain::within_sec_path(sec_path, || dispatch_l4(net_ns_id, iface, chain.at, ctx))
}

/// `ipv6_frag_rcv`: the Fragment header is next in `chain`. `Ok` once the packet is whole:
/// it takes the place of the fragment, with what was before that header in the first one, and
/// whether its transport checksum is known to be right is returned, and how long the longest
/// fragment was. Else whether the fragment was taken.
#[inline(never)]
fn reassemble(
    chain: &mut Chain<'_>,
    now_ns: u64,
    csum_unnecessary: bool,
) -> Result<(bool, u32), bool> {
    const HEADER_LEN: usize = 8;
    let (net_ns_id, iface) = (chain.net_ns_id, chain.iface);
    let counters = mib::of(net_ns_id, iface);
    counters.ip(Ip6::ReasmReqds, 1);
    let refuse = |chain: &Chain<'_>, code: u8, pointer: usize| {
        counters.ip(Ip6::InHdrErrors, 1);
        chain.tell(Icmp6ErrorKind::ParameterProblem(code, pointer as u32));
        Err(false)
    };
    let Some(header) = chain.packet.get(chain.at..chain.at + HEADER_LEN) else {
        return refuse(chain, exthdrs::HEADER_FIELD, chain.at);
    };
    let word = u16::from_be_bytes([header[2], header[3]]);
    let (offset, more) = (usize::from(word & !7), word & 1 != 0);
    let behind = chain.at + HEADER_LEN;
    if offset == 0 && more && exthdrs::upper_header_is_cut(&chain.packet, behind, header[0]) {
        return refuse(chain, exthdrs::HEADERS_CUT, 0);
    }
    // `ip6_frag_queue`: it ends past the longest packet, or not where the next can begin.
    let len = chain.packet.len() - behind;
    let problem = if offset + len > usize::from(u16::MAX) {
        Some(chain.at + 2)
    } else {
        (more && len % 8 != 0).then_some(4)
    };
    let as_sent = chain.as_sent();
    let own_before = &chain.packet[IPV6_HDR_LEN..chain.at];
    let (assembled, expired) = reassemble_in(
        now_ns,
        Fragment6 {
            net_ns_id,
            iface,
            ifindex: crate::iface::ifindex_of_in(net_ns_id, iface).unwrap_or(0),
            src: chain.src(),
            dst: chain.dst(),
            header,
            payload: &chain.packet[chain.at + HEADER_LEN..],
            // A frame received as link-layer multicast or broadcast is
            // owed no error (§2.4(e.4)/(e.5)).
            invoking: if chain.l2_dst == L2Dst::Multicast {
                &[]
            } else {
                &as_sent
            },
            csum_unnecessary,
        },
        (chain.packet[6], own_before),
    );
    drop(as_sent);
    expired.iter().for_each(send_reassembly_timeout);
    if let Some(pointer) = problem {
        return refuse(chain, exthdrs::HEADER_FIELD, pointer);
    }
    // Without it, more is to come.
    let ((next_header, body, csum_unnecessary), rest) = assembled.ok_or(true)?;
    let Unfragmented {
        before,
        protocol,
        max_size,
    } = rest;
    // Where the home address was is where it is in the first fragment too, if that has the
    // same headers.
    if before != own_before {
        chain.care_of = None;
    }
    let at = IPV6_HDR_LEN + before.len();
    let Ok(len) = u16::try_from(before.len() + body.len()) else {
        counters.ip(Ip6::ReasmFails, 1);
        return Err(false);
    };
    counters.ip(Ip6::ReasmOKs, 1);
    let (before, last) = crate::rx_headers::followed_by(before, next_header);
    let mut whole = chain.packet[..IPV6_HDR_LEN].to_vec();
    whole[4..6].copy_from_slice(&len.to_be_bytes());
    whole[6] = last.map_or(next_header, |_| protocol);
    whole.extend_from_slice(&before);
    whole.extend_from_slice(&body);
    (chain.nhoff, chain.at) = (last.map_or(6, |last| IPV6_HDR_LEN + last), at);
    chain.packet = Cow::Owned(whole);
    Ok((csum_unnecessary, max_size))
}

fn is_link_local(addr: &[u8; 16]) -> bool {
    addr[0] == 0xfe && addr[1] & 0xc0 == 0x80
}

/// `ipv6_hop_ra`: what the Router Alert option of `packet` says, which starts with its
/// IPv6 header (RFC 2711).
pub(crate) fn router_alert(packet: &[u8]) -> Option<u16> {
    const PAD1: u8 = 0;
    const ROUTER_ALERT: u8 = 5;
    if packet.get(6) != Some(&NEXT_HEADER_HBH) {
        return None;
    }
    let header = packet.get(IPV6_HDR_LEN..)?;
    let mut options = header.get(2..(usize::from(*header.get(1)?) + 1) * 8)?;
    while let Some((&kind, rest)) = options.split_first() {
        if kind == PAD1 {
            options = rest;
            continue;
        }
        let (&len, rest) = rest.split_first()?;
        let (value, rest) = rest.split_at_checked(usize::from(len))?;
        if kind == ROUTER_ALERT {
            let value = <[u8; 2]>::try_from(value).ok()?;
            return Some(u16::from_be_bytes(value));
        }
        options = rest;
    }
    None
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
    /// [`Chain::care_of`].
    care_of: Option<usize>,
    /// Where the packet says which protocol it is for.
    nhoff: usize,
    /// `skb->mark`.
    mark: u32,
    /// `IP6CB(skb)->frag_max_size`, 0 for a packet without one.
    frag_max: u32,
}

/// `ip6_protocol_deliver_rcu` for the packet of `err_ctx`, whose headers up to `at` are done
/// with.
fn dispatch_l4(net_ns_id: u64, iface: &str, at: usize, mut err_ctx: Icmp6ErrorCtx<'_>) -> bool {
    let csum_unnecessary = err_ctx.csum_unnecessary;
    let whole = err_ctx.invoking;
    let Ok(ip) = Ipv6Header::decode(whole) else {
        return false;
    };
    let (src_ip, dst_ip) = (ip.src_ip, ip.dst_ip);
    let meta = crate::udp_sock::RxIpMeta {
        ttl: ip.hop_limit,
        tos: ip.traffic_class,
        ..Default::default()
    };
    let (proto, l4) = (whole[err_ctx.nhoff], whole.get(at..).unwrap_or_default());
    let _received = crate::reuseport::received::packet(whole, at, proto);
    let asked = proto != NEXT_HEADER_TCP || crate::tcp::pkt_options::wanted();
    let _headers = asked.then(|| RxHeadersScope::of(whole, at, err_ctx.frag_max));
    // `raw6_local_deliver`, before the transport looks at it.
    let raw = match proto {
        NEXT_HEADER_ICMPV6 => {
            raw_icmp6(net_ns_id, iface, &ip, l4, &mut err_ctx);
            false
        }
        _ => crate::ipv6::raw::deliver(&crate::ipv6::raw::Received {
            net_ns_id,
            iface,
            source: src_ip,
            destination: dst_ip,
            protocol: proto,
            hop_limit: ip.hop_limit,
            traffic_class: ip.traffic_class,
            body: l4,
        }),
    };
    // IPsec: ESP / AH / ESP-in-UDP, and the inbound policy check.
    if crate::xfrm::active() {
        let packet = err_ctx.invoking;
        let done = crate::xfrm::input::dispatch6(net_ns_id, iface, proto, l4.len(), packet);
        if let Some(done) = done {
            return done;
        }
    }
    let known = matches!(
        proto,
        NEXT_HEADER_ICMPV6
            | NEXT_HEADER_UDP
            | NEXT_HEADER_TCP
            | exthdrs::NEXTHDR_NONE
            | IPPROTO_ESP
            | IPPROTO_AH
            | IPPROTO_COMP
    );
    // Nobody in the group wants to hear the sender. Routers and what they answer to are
    // heard all the same (`ipv6_is_mld`).
    if known
        && dst_ip[0] == 0xff
        && !(proto == NEXT_HEADER_ICMPV6 && l4.first().is_some_and(|kind| mld::is_mld(*kind)))
        && mcast::is_member(net_ns_id, iface, &dst_ip, Some(&src_ip)) == Some(false)
    {
        mib::of(net_ns_id, iface).ip(Ip6::InDiscards, 1);
        return false;
    }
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
                flow_label: ip.flow_label,
                mark: err_ctx.mark,
            };
            handle_tcp6(net_ns_id, iface, src_ip, dst_ip, l4, rx, csum_unnecessary)
        }
        // `ipv6_nodata_rcv`.
        exthdrs::NEXTHDR_NONE => true,
        // `xfrm6_rcv` without any state.
        IPPROTO_ESP | IPPROTO_AH | IPPROTO_COMP => false,
        _ if raw => true,
        _ => {
            // `ICMPV6_UNK_NEXTHDR`.
            let kind = Icmp6ErrorKind::ParameterProblem(1, err_ctx.nhoff as u32);
            let sent = exthdrs::as_sent(whole, err_ctx.care_of);
            answer_error(net_ns_id, iface, err_ctx.l2_dst, kind, &sent, err_ctx.mark);
            false
        }
    }
}

/// `raw6_local_deliver` for an ICMPv6 message: the raw sockets of the namespace of `iface` get
/// it whatever the host does about it. They learn the ingress device and hop limit
/// (`inet6_iif(skb)`, `ipv6_hdr(skb)->hop_limit`). That the checksum is right is noted in
/// `ctx`, so that it is looked at once.
#[inline(never)]
fn raw_icmp6(
    net_ns_id: u64,
    iface: &str,
    ip: &Ipv6Header,
    message: &[u8],
    ctx: &mut Icmp6ErrorCtx<'_>,
) {
    if Icmpv6Header::decode(message).is_none() {
        return;
    }
    let is_right = ctx.csum_unnecessary
        || pseudo_checksum(ip.src_ip, ip.dst_ip, NEXT_HEADER_ICMPV6, message) == 0;
    ctx.csum_unnecessary = is_right;
    let arrived = arrived_icmp6(net_ns_id, iface, ctx.invoking, ip);
    icmp6_sock::deliver_raw(net_ns_id, &arrived, message, is_right);
}

/// What sockets are told of an ICMPv6 message in `packet`, whose header is `ip`.
fn arrived_icmp6(
    net_ns_id: u64,
    iface: &str,
    packet: &[u8],
    ip: &Ipv6Header,
) -> icmp6_sock::Icmp6Rx {
    icmp6_sock::Icmp6Rx {
        ifindex: crate::iface::ifindex_of_in(net_ns_id, iface).unwrap_or(0),
        hop_limit: ip.hop_limit,
        flowinfo: flowinfo_of(packet),
        hwtstamp_ns: crate::sock_tstamp::current_rx_hwtstamp(),
        ..icmp6_sock::Icmp6Rx::between(ip.src_ip, ip.dst_ip)
    }
}

fn handle_tcp6(
    net_ns_id: u64,
    iface: &str,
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
    // `ipv6_unicast_destination`: no connection is made to an address that other hosts
    // have too, and nobody is told so (`tcp_v6_conn_request`, `tcp_v6_send_reset`).
    if anycast::is_for(net_ns_id, iface, &dst_ip) {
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
    mut meta: crate::udp_sock::RxIpMeta,
    datagram: &[u8],
    err_ctx: Icmp6ErrorCtx<'_>,
) -> bool {
    use crate::udp_rx::{length_of, pseudo6, UdpSum};
    const UDP_HDR_LEN: usize = 8;
    let counters = mib::of(net_ns_id, iface);
    // IPv6 UDP jumbograms use a zero length and require a Jumbo Payload
    // option. That extension is not accepted by this stack yet, so zero and
    // ordinary malformed lengths are silently discarded.
    let Some(length) = length_of(datagram) else {
        counters.udp(Udp6::InErrors);
        return true;
    };
    let datagram = &datagram[..length];
    let payload = &datagram[UDP_HDR_LEN..];
    let wrong = || {
        counters.udp(Udp6::InCsumErrors);
        counters.udp(Udp6::InErrors);
        true
    };
    // `udp6_csum_init`. Unlike over IPv4 a datagram without a checksum is for a socket or a
    // tunnel that asks for such ones alone (RFC 8200 §8.1, RFC 6935), whatever the device
    // says of it.
    let sum = if datagram[6..8] == [0, 0] {
        Some(UdpSum::Missing)
    } else if err_ctx.csum_unnecessary {
        Some(UdpSum::Right)
    } else {
        UdpSum::init(pseudo6(src_ip, dst_ip, length), datagram)
    };
    let Some(mut sum) = sum else {
        return wrong();
    };
    let src_port = u16::from_be_bytes([datagram[0], datagram[1]]);
    let dst_port = u16::from_be_bytes([datagram[2], datagram[3]]);
    let ifindex = crate::iface::ifindex_of_in(net_ns_id, iface).unwrap_or(0);
    // `encap_rcv` of a UDP tunnel socket (that of a `wireguard` or a `vxlan` device), after
    // a look at the checksum.
    let tunnel = || {
        crate::wireguard::device::owns_udp_port(net_ns_id, dst_port)
            || crate::vxlan::owns_udp_port(net_ns_id, dst_port, true)
    };
    if sum != UdpSum::Right && tunnel() && !sum.is_right(payload) {
        let needs_none =
            sum == UdpSum::Missing && crate::vxlan::v6::takes_zero_checksum(net_ns_id, datagram);
        if !needs_none {
            return wrong();
        }
    }
    meta.sum = sum;
    // `vxlan_rcv` drops what is for no network of its devices.
    if crate::wireguard::device::encap_rcv_v6(net_ns_id, src_ip, dst_ip, datagram, ifindex)
        || crate::vxlan::encap_rcv_v6(net_ns_id, src_ip, datagram)
        || crate::vxlan::owns_udp_port(net_ns_id, dst_port, true)
    {
        counters.udp(Udp6::InDatagrams);
        return true;
    }
    let delivered = crate::udp_sock::user_deliver(
        net_ns_id, &src_ip, src_port, &dst_ip, dst_port, payload, ifindex, meta,
    );
    // One that a socket has is counted when it is read.
    if !delivered {
        // "No socket. Drop packet silently, if checksum is wrong".
        if dst_ip[0] != 0xff && !sum.is_right(payload) {
            return wrong();
        }
        counters.udp(if dst_ip[0] == 0xff {
            // `__udp6_lib_mcast_deliver`.
            Udp6::IgnoredMulti
        } else {
            Udp6::NoPorts
        });
    }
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
        let _ = send_marked_error(
            net_ns_id,
            iface,
            dst_ip,
            Icmp6ErrorKind::DestinationUnreachable(4),
            &exthdrs::as_sent(err_ctx.invoking, err_ctx.care_of),
            err_ctx.mark,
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
    // that read router messages got them even so (`raw_icmp6`) and
    // check the hop limit themselves.
    let from_link = hop_limit == ICMPV6_ND_HOP_LIMIT
        && !(ctx.fragmented && device_in(net_ns_id, iface, Key::SuppressFragNdisc) != 0);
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
        return true;
    }
    counters.icmp_message(hdr.typ, false);
    // `ping_rcv`: an Echo Reply goes to its ping socket.
    if let Ok(ip) = Ipv6Header::decode(ctx.invoking) {
        let arrived = arrived_icmp6(net_ns_id, iface, ctx.invoking, &ip);
        crate::ipv6::echo::received(net_ns_id, &arrived, body);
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
            true
        }
        ICMPV6_PACKET_TOO_BIG => {
            update_path_mtu(net_ns_id, iface, ifindex, hop_limit, body);
            let rx = ErrorRx::now(dst_ip, ifindex, hop_limit, class_of(ctx.invoking));
            notify_quoted6(net_ns_id, src_ip, body, rx, None);
            true
        }
        ICMPV6_ECHO_REQUEST | icmp_probe::REQUEST6 => {
            // Build a matching Echo Reply and transmit it (RFC 4443
            // §4.2: id, sequence and data are echoed unmodified).
            if body.len() < 8 {
                return false;
            }
            // No reply is addressable to the Unspecified Address or
            // to a multicast source.
            if src_ip == [0; 16] || src_ip[0] == 0xff {
                return true;
            }
            // An extended one (RFC 8335) asks for a device.
            let probe = hdr.typ == icmp_probe::REQUEST6;
            if probe && !icmp_probe::is_on(net_ns_id) {
                return true;
            }
            // RFC 4443 §2.2(a)/(b) + §4.2: a unicast request is
            // answered from the address it was sent to; a
            // multicast/anycast request from a unicast address of
            // the receiving interface.
            let Some(src) = icmp_limit::echo_source(net_ns_id, iface, &src_ip, &dst_ip) else {
                return true;
            };
            if !icmp_limit::allows(net_ns_id, iface, ICMPV6_ECHO_REPLY, &src_ip) {
                return true;
            }
            // The checksum is that of the whole once it leaves.
            let mut reply = body.to_vec();
            reply[0] = ICMPV6_ECHO_REPLY;
            reply[2..4].fill(0);
            if probe {
                let Some((code, state)) = icmp_probe::answer(net_ns_id, body) else {
                    return true;
                };
                (reply[0], reply[1], reply[7]) = (icmp_probe::REPLY6, code, state);
            }
            // The reply has the traffic class of the request, and its label if
            // `flowlabel_reflect` says so.
            let asked = flowinfo_of(ctx.invoking);
            let whole = flowlabel::reflects(net_ns_id, flowlabel::Reflect::EchoReplies);
            let tx = Icmp6TxOpts {
                flowinfo: if whole {
                    asked
                } else {
                    asked & !flowlabel::MASK
                },
                by: crate::route::RouteBy {
                    mark: reply_mark(net_ns_id, ctx.mark),
                    ..Default::default()
                },
                ..Default::default()
            };
            let hop_limit = icmp6_hop_limit(net_ns_id, iface, &src, &src_ip);
            // A cold neighbor cache queues the reply (NeighborPending)
            // and solicits; any other send failure drops it silently
            // — the request itself was already consumed.
            let sent = send_icmp6_prio_in(net_ns_id, iface, src, src_ip, &reply, hop_limit, 0, tx);
            if sent == Err(Icmp6SendError::MessageTooLong) {
                counters.icmp(Icmp6::OutErrors);
            }
            true
        }
        ICMPV6_ECHO_REPLY => true,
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
                answer @ ndp::NdRxResult::SendBody { .. } => {
                    send_neighbour_answer(net_ns_id, iface, answer);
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
            // devices it manages and reads the RA itself, from a raw
            // socket.
            if from_link {
                take_advertisement(net_ns_id, iface, src_ip, body);
            }
            true
        }
        ICMPV6_ROUTER_SOLICITATION => {
            // Hosts do not respond, and that of a router is radvd's to give.
            if from_link {
                ndp::on_rs_in(net_ns_id, iface, src_ip, body);
            }
            true
        }
        ICMPV6_REDIRECT => {
            let _ = ndp::on_redirect_in(net_ns_id, iface, src_ip, body);
            true
        }
        mld::QUERY => {
            // `__mld_query_work`: only a router on this link asks for groups, and all
            // that it passes look at what it asks (RFC 3810 §6.2).
            let asked = is_link_local(&src_ip) && hop_limit == 1;
            if asked && router_alert(ctx.invoking) == Some(0) {
                mcast::heard_query(net_ns_id, iface, body);
            }
            true
        }
        mld::REPORT_V1 => {
            // `__mld_report_work`: not one that only this host has got, as the router
            // may not have heard it.
            let shared = iface != "lo" && ctx.l2_dst != L2Dst::Unicast;
            let from_link = src_ip == [0; 16] || is_link_local(&src_ip);
            if let Some(group) = body.get(8..24).filter(|_| shared && from_link) {
                let mut addr = [0; 16];
                addr.copy_from_slice(group);
                mcast::heard_report(net_ns_id, iface, &addr);
            }
            true
        }
        _ => true,
    }
}

/// A router advertisement, and `addrconf_prefix_rcv` for its prefixes: SLAAC over
/// each autonomous one while the device's `autoconf` is on, with RFC 8981 temporary
/// addresses while `use_tempaddr` is above 0.
#[inline(never)]
pub(crate) fn take_advertisement(net_ns_id: u64, iface: &str, router: [u8; 16], body: &[u8]) {
    let now = narf_scheduler::narf_time::monotonic_ns();
    let _ = ndp::take_ra(net_ns_id, iface, router, body, now, true);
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

/// Install the userspace layer's error input, with its first datagram socket.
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
/// port table this crate cannot see, with its first datagram socket.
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
            pmtu_expires_at(net_ns_id),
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
    let (out, next) = match route {
        crate::ipv6::route::NextHop::Direct(out) => (out, sent.dst_ip),
        crate::ipv6::route::NextHop::Gateway { iface, gateway } => (iface, gateway),
        crate::ipv6::route::NextHop::Unreachable => return,
    };
    // `__ip6_rt_update_pmtu`: the packet has got further than to the neighbour.
    ndp::neigh_confirm(net_ns_id, &out, &next);
    let Some(out) = crate::iface::lookup_in(net_ns_id, &out) else {
        return;
    };
    // A route that locks its MTU is no exception.
    let route = crate::ipv6::route::packet_metrics_in(net_ns_id, &sent.dst_ip, &out.name, &flow);
    if mtu >= path_mtu_by(&out, &sent.dst_ip, &route) {
        return;
    }
    PMTU.lock().insert(
        (net_ns_id, sent.dst_ip),
        PathMtu {
            mtu,
            expires_ns: pmtu_expires_at(net_ns_id),
        },
    );
    crate::ipv6::dst_gc::exception_came(net_ns_id);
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

/// `rt6_flush_exceptions`: a route to `prefix/len` has gone, or come, so that the ways there are
/// others. Nothing is known of them yet.
pub(crate) fn path_mtus_forget(net_ns_id: u64, prefix: &[u8; 16], len: u8) {
    if crate::ip_pmtu::generation() == 0 {
        return;
    }
    let within = |dst: &[u8; 16]| crate::ipv6::route::match_prefix(dst, prefix, len);
    let mut table = PMTU.lock();
    table.retain(|(ns, dst), _| *ns != net_ns_id || !within(dst));
}

/// [`path_mtus_forget`] for the routes to `nets`.
pub(crate) fn path_mtus_forget_within(net_ns_id: u64, nets: &crate::prefix_trie::Prefixes) {
    if crate::ip_pmtu::generation() == 0 {
        return;
    }
    let within = |dst: &[u8; 16]| nets.cover(u128::from_be_bytes(*dst));
    let mut table = PMTU.lock();
    table.retain(|(ns, dst), _| *ns != net_ns_id || !within(dst));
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

/// Forget the path MTUs of `net_ns_id` whose time is over.
pub(crate) fn forget_old_path_mtus(net_ns_id: u64, now_ns: u64) {
    PMTU.lock()
        .retain(|(ns, _), known| *ns != net_ns_id || now_ns < known.expires_ns);
}

/// Forget the path MTU of `destination`.
#[doc(hidden)]
pub fn __forget_path_mtu_for_test(net_ns_id: u64, destination: [u8; 16]) {
    PMTU.lock().remove(&(net_ns_id, destination));
}

/// An error has said that the way to `destination` takes packets of `mtu` bytes.
#[cfg(any(test, feature = "kernel-test"))]
pub(crate) fn __note_path_mtu_for_test(net_ns_id: u64, destination: [u8; 16], mtu: u32) {
    let expires_ns = pmtu_expires_at(net_ns_id);
    let known = PathMtu { mtu, expires_ns };
    PMTU.lock().insert((net_ns_id, destination), known);
    crate::ip_pmtu::changed();
}

/// Destinations with a learned path MTU in `net_ns_id`.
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
    crate::icmp_limit::__reset_for_test();
    icmp_limit::__reset_for_test();
}
