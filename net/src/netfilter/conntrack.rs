// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Connection tracking — flow-tuple hash table + state machine.
//!
//! Models Linux's `nf_conn` from `net/netfilter/nf_conntrack_core.c`.
//! Each tracked flow has:
//!
//! - An *original* tuple (the direction of the first packet seen)
//! - A *reply* tuple (what we expect the response to look like; NAT
//!   may rewrite this so it differs from `invert(original)`)
//! - A state machine — `NEW` until a reply is seen, then `ESTABLISHED`.
//!   TCP follows the connection's states and windows ([`tcp`]).
//! - An expiry deadline; an entry idle past it is gone.
//!
//! A flow is tracked only in a namespace whose ruleset reads connection
//! state or translates addresses. The first hook looks at a packet once
//! ([`track`]) and the packet keeps the flow it was found to be of
//! ([`CtRef`]) through all later ones; one that has none is invalid. A new
//! flow gets into the table when its first packet has passed the filters
//! ([`conntrack_confirm`]). A namespace has a table for IPv4 and one for IPv6
//! packets, together bounded by `nf_conntrack_max`, sized by RAM. The map is
//! keyed by the tuple in *both* directions (original and
//! reply), so lookup from either side finds the same entry — matches
//! `__nf_conntrack_find()` in `net/netfilter/nf_conntrack_core.c:790`.

use crate::tcb_map::TcbMap;
use alloc::collections::VecDeque;
use alloc::sync::Arc;
use core::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

use narf_lib::sync::IrqSafeSpinLock;
use narf_lib::sysctl::conntrack::{self as sysctl, timeout_ns, Tunables};
use narf_lib::tcb_map::TcbChunks;

use super::filter::Filter;
use super::namespace::NetfilterNamespace;
use super::nat::Nat;
use super::{
    Address, HookPoint, L3Proto, L4Proto, PktCtx, Tuple, Verdict, NFPROTO_IPV4, NFPROTO_IPV6,
    NF_IP_PRI_CONNTRACK, NF_IP_PRI_CONNTRACK_DEFRAG,
};
use crate::ip_fragment::{self, DefragUser};

pub(super) mod tcp;

pub use tcp::TcpCtState;
use tcp::{Segment, TcpTrack};

/// Entries one insertion looks at (`NF_CT_EVICTION_RANGE`).
const SWEEP: usize = 8;

/// Packets that may be on their way through loopback at once and keep their
/// flow.
const LOOPED: usize = 64;

/// Generic conntrack state. Mirrors `enum ip_conntrack_status` bits
/// in Linux `include/uapi/linux/netfilter/nf_conntrack_common.h`.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum CtState {
    /// First packet of a flow — no reply yet.
    New,
    /// Both directions seen.
    Established,
    /// Related to an existing connection (e.g. ICMP error).
    Related,
    /// Doesn't fit — bad flags, out-of-window.
    Invalid,
}

/// `IPPROTO_ICMPV6`.
const ICMPV6: u8 = 58;

/// `UDP_CT_UNREPLIED` flows become streams after this long.
const UDP_STREAM_AFTER_NS: u64 = 2 * 1_000_000_000;

/// `nf_conntrack_init_start`: the default `nf_conntrack_max` of a machine
/// with `ram_bytes` of memory.
pub(super) fn max_for_ram(ram_bytes: u64) -> u32 {
    const GIB: u64 = 1 << 30;
    if ram_bytes > 4 * GIB {
        262_144
    } else if ram_bytes > GIB {
        65_536
    } else {
        // 1/16384 of memory in 8-byte hash buckets, and an entry a bucket.
        ((ram_bytes / 16384 / 8) as u32).max(1024)
    }
}

/// Size the tables for `ram_bytes` of memory, at boot.
pub fn set_max_from_ram(ram_bytes: u64) {
    let max = max_for_ram(ram_bytes);
    sysctl::MAX.store(max, Ordering::Relaxed);
    sysctl::BUCKETS.store(max, Ordering::Relaxed);
}

/// A tracked flow (`struct nf_conn`).
type Flow<A> = Arc<IrqSafeSpinLock<ConntrackEntry<A>>>;

/// `skb->_nfct`: the flow that a packet is of, and how it is
/// (`enum ip_conntrack_info`).
#[derive(Clone, Debug)]
pub struct CtRef<A = [u8; 4]> {
    flow: Flow<A>,
    state: CtState,
    /// `IP_CT_IS_REPLY`: the packet goes to the flow's originator.
    reply: bool,
    /// The packet is the flow's first and the table does not have the flow
    /// yet (`IPS_CONFIRMED` is clear).
    unconfirmed: bool,
}

impl<A: Address> CtRef<A> {
    /// The id of the flow.
    pub fn id(&self) -> u64 {
        self.flow.lock().id
    }

    /// What `ct state` is for the packet.
    pub fn state(&self) -> CtState {
        self.state
    }

    pub(super) fn is_reply(&self) -> bool {
        self.reply
    }

    pub(super) fn is_unconfirmed(&self) -> bool {
        self.unconfirmed
    }

    /// The tuples of the flow: of its first packet, and of the answers to it.
    pub(super) fn tuples(&self) -> (Tuple<A>, Tuple<A>) {
        tuples(&self.flow)
    }

    /// `nf_conntrack_alter_reply`: the answers look like `reply`. Only while the
    /// table does not have the flow yet.
    pub(super) fn set_reply(&self, reply: Tuple<A>) {
        self.flow.lock().reply = reply;
    }

    /// `nf_nat_masquerade_ipv4`: the flow leaves from the address of `iface`.
    pub(super) fn set_masquerade(&self, iface: &str) {
        self.flow.lock().masquerade = Some(device(iface));
    }

    /// `nf_nat_oif_changed`: whether the flow leaves from the address of another
    /// device than `iface`.
    pub(super) fn is_masqueraded_elsewhere(&self, iface: &str) -> bool {
        let masquerade = self.flow.lock().masquerade;
        masquerade.is_some_and(|masquerade| masquerade != device(iface))
    }

    /// `nf_conntrack_attach`: how an ICMP error is of the flow that this host sends
    /// about the packet. It goes the other way, and begins no flow even if the
    /// packet did.
    pub(crate) fn of_error(&self) -> Self {
        Self {
            flow: self.flow.clone(),
            state: CtState::Related,
            reply: !self.reply,
            unconfirmed: false,
        }
    }
}

/// The name of a device, of which `IFNAMSIZ` bytes count.
type Device = [u8; 16];

fn device(name: &str) -> Device {
    let mut device = [0; 16];
    for (to, from) in device.iter_mut().zip(name.as_bytes()) {
        *to = *from;
    }
    device
}

/// The original tuple of `flow`, and that of the answers.
fn tuples<A: Address>(flow: &Flow<A>) -> (Tuple<A>, Tuple<A>) {
    let flow = flow.lock();
    (flow.original, flow.reply)
}

/// `allow_clash` of `struct nf_conntrack_l4proto`: whether packets of protocol
/// `proto` that begin one flow at once may all pass.
fn may_clash(proto: u8) -> bool {
    !matches!(
        L4Proto::from_u8(proto),
        L4Proto::Tcp | L4Proto::Icmp | L4Proto::Other(ICMPV6)
    )
}

/// Who sends the first packets of flows: address, port or ICMP identifier, and
/// protocol.
type Source<A> = (A, u16, u8);

/// The source of a flow whose original tuple is `tuple` (`hash_by_src`).
fn source<A: Address>(tuple: &Tuple<A>) -> Source<A> {
    let port = match L4Proto::from_u8(tuple.proto) {
        L4Proto::Icmp | L4Proto::Other(ICMPV6) => tuple.dst_port,
        _ => tuple.src_port,
    };
    (tuple.src_ip, port, tuple.proto)
}

/// One tracked flow.
#[derive(Debug)]
pub struct ConntrackEntry<A = [u8; 4]> {
    pub id: u64,
    /// Tuple in the original direction (the SYN sender's view).
    pub original: Tuple<A>,
    /// Tuple in the reply direction. After NAT this differs from
    /// `original.invert()`.
    pub reply: Tuple<A>,
    /// What a TCP flow is tracked by.
    pub tcp: Option<TcpTrack>,
    /// `IPS_SEEN_REPLY`: the responder answered.
    pub seen_reply: bool,
    /// `IPS_ASSURED`: a full exchange was seen, so the entry is never given
    /// up to make room.
    pub assured: bool,
    /// When the flow began, in monotonic ns.
    created_ns: u64,
    /// Last-touch timestamp in monotonic ns.
    pub last_seen_ns: u64,
    /// Expiry deadline in monotonic ns. `last_seen_ns + per-state-ns`.
    pub expires_at_ns: u64,
    /// [`Tracker::starts`] when the flow's last packet was seen.
    starts: u32,
    /// `IPS_NAT_CLASH`: another flow has the original tuple, and the table
    /// knows this one by its reply alone, for a second or until that comes.
    clash: bool,
    /// `nat->masq_index`: the device whose address a masqueraded flow has.
    masquerade: Option<Device>,
}

impl<A: Address> ConntrackEntry<A> {
    fn new(
        id: u64,
        original: Tuple<A>,
        tcp: Option<TcpTrack>,
        sysctl: &Tunables,
        now_ns: u64,
    ) -> Self {
        let timeout = match L4Proto::from_u8(original.proto) {
            L4Proto::Tcp => &sysctl.tcp_syn_sent,
            L4Proto::Udp => &sysctl.udp,
            L4Proto::Icmp => &sysctl.icmp,
            L4Proto::Other(ICMPV6) => &sysctl.icmpv6,
            L4Proto::Other(_) => &sysctl.generic,
        };
        Self {
            id,
            original,
            reply: original.invert(),
            tcp,
            seen_reply: false,
            assured: false,
            created_ns: now_ns,
            last_seen_ns: now_ns,
            expires_at_ns: now_ns + timeout_ns(timeout),
            starts: 0,
            clash: false,
            masquerade: None,
        }
    }

    /// `nf_conntrack_udp_packet`: a flow is a stream when its responder has
    /// answered and it goes on past one exchange.
    pub(super) fn udp_packet(&mut self, sysctl: &Tunables, now_ns: u64) {
        let stream = self.seen_reply && now_ns > self.created_ns + UDP_STREAM_AFTER_NS;
        self.assured |= stream;
        let timeout = if stream {
            &sysctl.udp_stream
        } else {
            &sysctl.udp
        };
        self.refresh(timeout_ns(timeout), now_ns);
    }

    /// `nf_ct_refresh_acct`: without another packet the flow ends in `idle_ns`.
    fn refresh(&mut self, idle_ns: u64, now_ns: u64) {
        // `IPS_FIXED_TIMEOUT`.
        if self.clash {
            return;
        }
        self.last_seen_ns = now_ns;
        self.expires_at_ns = now_ns + idle_ns;
    }

    /// Whether the entry may go to make room: it is not assured, or the
    /// connection is ending (`gc_worker_can_early_drop`).
    fn may_go(&self) -> bool {
        !self.assured || self.tcp.as_ref().is_some_and(|tcp| tcp.state.is_ending())
    }
}

/// `nf_conntrack_net::count`: the flows of a namespace, those of IPv4 and of
/// IPv6 packets together, which is what `nf_conntrack_max` bounds.
#[derive(Clone, Debug)]
enum Count {
    Initial,
    Of(Arc<AtomicUsize>),
}

/// [`Count`] of the initial namespace.
static INITIAL_COUNT: AtomicUsize = AtomicUsize::new(0);

impl Count {
    fn get(&self) -> &AtomicUsize {
        match self {
            Self::Initial => &INITIAL_COUNT,
            Self::Of(count) => count,
        }
    }

    /// Whether there are `max` flows.
    fn is_full(&self, max: usize) -> bool {
        self.get().load(Ordering::Relaxed) >= max
    }

    /// Count one flow more, unless there are `max`.
    fn reserve(&self, max: usize) -> bool {
        let count = self.get();
        let free = count.fetch_add(1, Ordering::Relaxed) < max;
        if !free {
            count.fetch_sub(1, Ordering::Relaxed);
        }
        free
    }
}

/// The flows of a table, under its one lock (then an entry's).
#[derive(Debug)]
struct Flows<A> {
    count: Count,
    /// Tuple → Entry id. Both `original` and `reply` tuples are keyed
    /// to the same id so a lookup from either side finds the flow.
    by_tuple: TcbMap<Tuple<A>, u64>,
    /// Entry storage, oldest flow first.
    by_id: TcbMap<u64, Flow<A>>,
    /// The ids of the flows whose source is translated (`nf_nat_bysource`).
    by_source: TcbMap<(Source<A>, u64), ()>,
    /// Where the next [`Self::sweep`] begins.
    cursor: u64,
}

/// A packet that left through loopback, by which it is known again when it
/// arrives, and its flow.
#[derive(Debug)]
struct Looped<A> {
    key: LoopKey<A>,
    ct: CtRef<A>,
}

/// What a packet on loopback is known by.
#[derive(Debug, PartialEq, Eq)]
struct LoopKey<A> {
    /// Length and identification; of an IPv6 packet, most of the flow label and
    /// the length.
    head: [u8; 4],
    tuple: Tuple<A>,
    /// What is of the transport header before TCP's checksum.
    transport: [u8; 16],
}

fn loop_key<A: Address>(packet: &[u8]) -> Option<LoopKey<A>> {
    let (_, l4, _) = A::transport(packet)?;
    let mut transport = [0; 16];
    for (to, from) in transport.iter_mut().zip(packet.get(l4..)?) {
        *to = *from;
    }
    Some(LoopKey {
        head: *packet.get(2..)?.first_chunk()?,
        tuple: A::tuple(packet)?,
        transport,
    })
}

/// Why a flow does not get into the table.
enum Refused<A> {
    /// The namespace has as many flows as it may.
    Full,
    /// Another flow has one of its tuples.
    Known(Flow<A>),
}

impl<A: Address> Flows<A> {
    const fn new(count: Count) -> Self {
        Self {
            count,
            by_tuple: TcbMap::new(),
            by_id: TcbMap::new(),
            by_source: TcbMap::new(),
            cursor: 0,
        }
    }

    /// The flow that `tuple` is of. One that has expired goes
    /// (`nf_ct_gc_expired`).
    fn find(&mut self, tuple: &Tuple<A>, now_ns: u64) -> Option<Flow<A>> {
        let id = *self.by_tuple.get(tuple)?;
        let flow = self.by_id.get(&id)?.clone();
        let expired = flow.lock().expires_at_ns <= now_ns;
        if expired {
            self.remove(id);
            return None;
        }
        Some(flow)
    }

    /// `nf_ct_delete`: whether the table had the flow.
    fn remove(&mut self, id: u64) -> bool {
        let Some(entry) = self.by_id.remove(&id) else {
            return false;
        };
        self.count.get().fetch_sub(1, Ordering::Relaxed);
        let (original, reply) = {
            let e = entry.lock();
            (e.original, e.reply)
        };
        for tuple in [original, reply] {
            if self.by_tuple.get(&tuple) == Some(&id) {
                self.by_tuple.remove(&tuple);
            }
        }
        if reply != original.invert() {
            self.by_source.remove(&(source(&original), id));
        }
        true
    }

    /// Look at the next few entries, dropping the expired ones and, when the
    /// namespace holds `max`, one more that is not assured or is ending: the one
    /// idle for longest (`early_drop`, `gc_worker`). Every insertion pays for one
    /// sweep, so expired entries go as new ones come, at a fixed cost.
    fn sweep(&mut self, now_ns: u64, max: usize) {
        let mut expired = [None; SWEEP];
        let mut spare: Option<(u64, u64)> = None;
        let mut last = None;
        let window = self
            .by_id
            .range(self.cursor..)
            .chain(self.by_id.range(..self.cursor));
        for (slot, (id, entry)) in expired.iter_mut().zip(window) {
            last = Some(*id);
            let e = entry.lock();
            if e.expires_at_ns <= now_ns {
                *slot = Some(*id);
            } else if e.may_go() && spare.is_none_or(|(seen, _)| e.last_seen_ns < seen) {
                spare = Some((e.last_seen_ns, *id));
            }
        }
        self.cursor = last.map_or(0, |id| id + 1);
        for id in expired.into_iter().flatten() {
            self.remove(id);
        }
        if self.count.is_full(max) {
            if let Some((_, id)) = spare {
                self.remove(id);
            }
        }
    }
}

/// Connection-tracking table of the flows between addresses `A`.
#[derive(Debug)]
pub struct Conntrack<A = [u8; 4]> {
    flows: IrqSafeSpinLock<Flows<A>>,
    /// The id of the next flow.
    next_id: AtomicU64,
    /// The latest packets to leave through loopback, oldest first.
    looped: IrqSafeSpinLock<VecDeque<Looped<A>>>,
    /// Hard cap on simultaneous entries; 0 is `nf_conntrack_max`.
    max_entries: usize,
    /// The timeouts and switches of the table's network namespace.
    sysctl: sysctl::Namespace,
}

/// The tables of network namespace `net_ns_id` for IPv4 and for IPv6 packets, of
/// `max_entries` flows together; 0 is `nf_conntrack_max`. They have the
/// namespace's own timeouts.
pub(super) fn tables(net_ns_id: u64, max_entries: usize) -> (Conntrack, Conntrack<[u8; 16]>) {
    let count = Count::Of(Arc::default());
    let sysctl = sysctl::of(net_ns_id);
    (
        Conntrack::counted(max_entries, count.clone(), sysctl.clone()),
        Conntrack::counted(max_entries, count, sysctl),
    )
}

impl<A: Address> Conntrack<A> {
    /// A table of its own of at most `max_entries` flows, with the timeouts of the
    /// initial namespace.
    pub fn new(max_entries: usize) -> Self {
        let count = Count::Of(Arc::default());
        Self::counted(max_entries, count, sysctl::Namespace::Initial)
    }

    const fn counted(max_entries: usize, count: Count, sysctl: sysctl::Namespace) -> Self {
        Self {
            flows: IrqSafeSpinLock::new(Flows::new(count)),
            next_id: AtomicU64::new(1),
            looped: IrqSafeSpinLock::new(VecDeque::new()),
            max_entries,
            sysctl,
        }
    }

    /// Look up an entry by tuple. Honors both original and reply
    /// directions — matches `__nf_conntrack_find()`.
    pub fn lookup(&self, t: &Tuple<A>) -> Option<Flow<A>> {
        let flows = self.flows.lock();
        let id = flows.by_tuple.get(t)?;
        flows.by_id.get(id).cloned()
    }

    /// [`Self::lookup`] of a flow that has not expired
    /// (`nf_conntrack_find_get`).
    fn find(&self, t: &Tuple<A>, now_ns: u64) -> Option<Flow<A>> {
        self.flows.lock().find(t, now_ns)
    }

    /// `nf_nat_used_tuple_new`: whether `reply` is already a tuple of another flow
    /// than the one that begins with a packet of `original`. Two first packets of
    /// that one at once, or one from each side, are no clash: they share the flow
    /// ([`Self::resolve_clash`]).
    pub(super) fn is_taken(&self, reply: &Tuple<A>, original: &Tuple<A>, now_ns: u64) -> bool {
        let Some(known) = self.find(reply, now_ns) else {
            return false;
        };
        let known = tuples(&known);
        let from_the_peer = known == (*reply, *original) && may_clash(original.proto);
        known.0 != *original && !from_the_peer
    }

    /// `find_appropriate_src`: the port, or ICMP identifier, that another flow from
    /// the source of `original` leaves `address` from.
    pub(super) fn port_of_source(&self, original: &Tuple<A>, address: A) -> Option<u16> {
        let source = source(original);
        let guard = self.flows.lock();
        let flows = &*guard;
        flows
            .by_source
            .range((source, 0)..=(source, u64::MAX))
            .take(SWEEP)
            .find_map(|((_, id), _)| {
                let (_, reply) = tuples(flows.by_id.get(id)?);
                (reply.dst_ip == address).then_some(reply.dst_port)
            })
    }

    /// `nf_nat_used_tuple_harder`: end the translated connection that has `reply`
    /// if it is over and that of `new` may take its place. Whether `reply` is free
    /// then.
    pub(super) fn succeed(&self, reply: &Tuple<A>, new: &CtRef<A>, now_ns: u64) -> bool {
        let new = new.flow.lock().tcp;
        let Some(new) = new else {
            return false;
        };
        let Some(old) = self.find(reply, now_ns) else {
            return true;
        };
        let id = {
            let old = old.lock();
            let translated = old.reply == *reply && old.original != reply.invert();
            let over = old.tcp.is_some_and(|old| new.may_succeed(&old));
            (translated && over).then_some(old.id)
        };
        id.is_some_and(|id| self.kill(id))
    }

    /// The most flows there may be.
    fn max(&self) -> usize {
        match self.max_entries {
            0 => sysctl::MAX.load(Ordering::Relaxed) as usize,
            max => max,
        }
    }

    /// `__nf_conntrack_alloc`: whether another flow may begin. When the namespace
    /// is full, one of this table that may go makes room for it.
    fn has_room(&self, now_ns: u64) -> bool {
        let max = self.max();
        let mut flows = self.flows.lock();
        if flows.count.is_full(max) {
            flows.sweep(now_ns, max);
        }
        !flows.count.is_full(max)
    }

    /// Give up a few entries that have expired, or one that may go, for a flow of
    /// the namespace's other table: `early_drop` looks at the flows of both. False
    /// when there were none.
    pub(super) fn make_room(&self, now_ns: u64) -> bool {
        let max = self.max();
        let mut flows = self.flows.lock();
        let before = flows.by_id.len();
        flows.sweep(now_ns, max);
        flows.by_id.len() < before
    }

    /// `nf_ct_kill`: forget flow `id`. `false` when it was gone already.
    fn kill(&self, id: u64) -> bool {
        self.flows.lock().remove(id)
    }

    /// Number of tracked flows.
    pub fn len(&self) -> usize {
        self.flows.lock().by_id.len()
    }

    /// True when no flows are currently tracked.
    pub fn is_empty(&self) -> bool {
        self.flows.lock().by_id.is_empty()
    }

    /// `init_conntrack`: the flow that begins with a packet of `original`, a
    /// TCP `segment` if any. The table does not have it yet. `None` when such a
    /// packet begins none: that takes a SYN, or an ACK of a connection older
    /// than the table while `nf_conntrack_tcp_loose` is set (`tcp_new`), or an
    /// ICMP or ICMPv6 request (`nf_conntrack_icmp_packet`, `valid_new` of
    /// `nf_conntrack_icmpv6_packet`).
    fn begin(
        &self,
        original: Tuple<A>,
        segment: Option<&Segment<'_>>,
        now_ns: u64,
    ) -> Option<Flow<A>> {
        let tcp = match segment {
            Some(segment) => {
                let loose = self.sysctl.tcp_loose.load(Ordering::Relaxed) != 0;
                Some(TcpTrack::new(segment, loose)?)
            }
            None => None,
        };
        let kind = original.src_port >> 8;
        let begins = match L4Proto::from_u8(original.proto) {
            L4Proto::Icmp => matches!(kind, 8 | 13 | 15 | 17),
            L4Proto::Other(ICMPV6) => matches!(kind, 128 | 139),
            _ => true,
        };
        begins.then(|| self.new_flow(original, tcp, now_ns))
    }

    fn new_flow(&self, original: Tuple<A>, tcp: Option<TcpTrack>, now_ns: u64) -> Flow<A> {
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let entry = ConntrackEntry::new(id, original, tcp, &self.sysctl, now_ns);
        Arc::new(IrqSafeSpinLock::new(entry))
    }

    /// `__nf_conntrack_confirm`: from now on both tuples of `flow` find it. When
    /// there is no room, `other`, the [`Self::make_room`] of the namespace's other
    /// table, is asked for some.
    fn insert(
        &self,
        flow: &Flow<A>,
        now_ns: u64,
        other: &dyn Fn(u64) -> bool,
    ) -> Result<(), Refused<A>> {
        match self.try_insert(flow, now_ns) {
            Err(Refused::Full) if other(now_ns) => self.try_insert(flow, now_ns),
            result => result,
        }
    }

    fn try_insert(&self, flow: &Flow<A>, now_ns: u64) -> Result<(), Refused<A>> {
        let max = self.max();
        let (id, original, reply) = {
            let e = flow.lock();
            (e.id, e.original, e.reply)
        };
        let mut flows = self.flows.lock();
        for tuple in [original, reply] {
            if let Some(known) = flows.find(&tuple, now_ns) {
                return Err(Refused::Known(known));
            }
        }
        flows.sweep(now_ns, max);
        if !flows.count.reserve(max) {
            return Err(Refused::Full);
        }
        {
            // The timeout runs from here on, not from the first hook.
            let mut e = flow.lock();
            e.expires_at_ns += now_ns.saturating_sub(e.last_seen_ns);
            e.last_seen_ns = now_ns;
        }
        flows.by_tuple.insert(original, id);
        flows.by_tuple.insert(reply, id);
        if reply != original.invert() {
            flows.by_source.insert((source(&original), id), ());
        }
        flows.by_id.insert(id, flow.clone());
        Ok(())
    }

    /// `nf_ct_resolve_clash`: `known` got into the table with a tuple of `flow`
    /// while the first packet of that was on its way. The flow that the packet is
    /// of now, or `None` when it has to be dropped.
    #[cold]
    fn resolve_clash(
        &self,
        known: Flow<A>,
        flow: &Flow<A>,
        now_ns: u64,
        other: &dyn Fn(u64) -> bool,
    ) -> Option<Flow<A>> {
        let (original, reply) = tuples(flow);
        if !may_clash(original.proto) {
            return None;
        }
        // `nf_ct_can_merge`: another first packet of the same flow, or one from
        // its other side.
        let theirs = tuples(&known);
        if theirs == (original, reply) || theirs == (reply, original) {
            return Some(known);
        }
        match self.insert_reply(flow, now_ns) {
            Err(Refused::Full) if other(now_ns) => self.insert_reply(flow, now_ns).ok(),
            result => result.ok(),
        }
    }

    /// `nf_ct_resolve_clash_harder`: the packet was translated in another way than
    /// the one before it. An answer to it finds the flow that is returned, for a
    /// second, and the next packets are those of the other flow.
    fn insert_reply(&self, flow: &Flow<A>, now_ns: u64) -> Result<Flow<A>, Refused<A>> {
        const LASTS_NS: u64 = 1_000_000_000;
        let max = self.max();
        let mut flows = self.flows.lock();
        let own = tuples(flow);
        if let Some(known) = flows.find(&own.1, now_ns) {
            // One more packet, translated as the one that this flow is there for.
            return if tuples(&known) == own {
                Ok(known)
            } else {
                Err(Refused::Known(known))
            };
        }
        flows.sweep(now_ns, max);
        if !flows.count.reserve(max) {
            return Err(Refused::Full);
        }
        let id = {
            let mut e = flow.lock();
            e.clash = true;
            e.last_seen_ns = now_ns;
            e.expires_at_ns = now_ns + LASTS_NS;
            e.id
        };
        flows.by_tuple.insert(own.1, id);
        flows.by_id.insert(id, flow.clone());
        Ok(flow.clone())
    }

    /// Insert a new flow originating from `original`. Returns the new
    /// entry's Arc. If a same-tuple entry already exists, returns the
    /// existing one (no double-insert). `None` when the table is full and
    /// no entry nearby may be given up (`__nf_conntrack_alloc`).
    pub fn insert_new(&self, original: Tuple<A>, now_ns: u64) -> Option<Flow<A>> {
        self.insert_with_room(original, now_ns, &|_| false)
    }

    /// [`Self::insert_new`] that asks `other` for room when there is none
    /// ([`Self::insert`]).
    pub(super) fn insert_with_room(
        &self,
        original: Tuple<A>,
        now_ns: u64,
        other: &dyn Fn(u64) -> bool,
    ) -> Option<Flow<A>> {
        let flow = self.new_flow(original, None, now_ns);
        match self.insert(&flow, now_ns, other) {
            Ok(()) => Some(flow),
            Err(Refused::Known(known)) => Some(known),
            Err(Refused::Full) => None,
        }
    }

    /// `packet` goes to loopback, where it arrives as the packet of `ct` that
    /// it is (`loopback_xmit` hands on the skb).
    fn loop_out(&self, packet: &[u8], ct: CtRef<A>) {
        let Some(key) = loop_key(packet) else {
            return;
        };
        let mut looped = self.looped.lock();
        looped.retain(|sent| sent.key != key);
        if looped.len() == LOOPED {
            looped.pop_front();
        }
        looped.push_back(Looped { key, ct });
    }

    /// The flow of a packet that arrives on loopback.
    fn loop_in(&self, packet: &[u8]) -> Option<CtRef<A>> {
        let key = loop_key(packet)?;
        let mut looped = self.looped.lock();
        let at = looped.iter().rposition(|sent| sent.key == key)?;
        looped.remove(at).map(|sent| sent.ct)
    }

    /// Walk every entry's expiry and evict the stale ones. Returns
    /// the number of entries removed.
    pub fn reap_expired(&self, now_ns: u64) -> usize {
        let mut flows = self.flows.lock();
        let stale: TcbChunks<u64> = flows
            .by_id
            .iter()
            .filter(|(_, e)| e.lock().expires_at_ns <= now_ns)
            .map(|(id, _)| *id)
            .collect();
        for id in &stale {
            flows.remove(*id);
        }
        stale.len()
    }

    /// The live flow of a packet with tuple `t`, either way, for a listing.
    fn snapshot_of(&self, t: &Tuple<A>) -> Option<ConntrackSnapshot<A>> {
        let now = narf_scheduler::narf_time::monotonic_ns();
        let entry = self.find(t, now)?;
        let e = entry.lock();
        Some(snapshot_entry(&e, now, Arc::strong_count(&entry) as u32))
    }

    /// Forget all flows.
    pub(super) fn clear(&self) {
        // What it keeps of packets on loopback has flows too.
        let looped = core::mem::take(&mut *self.looped.lock());
        let old = {
            let mut flows = self.flows.lock();
            let empty = Flows::new(flows.count.clone());
            core::mem::replace(&mut *flows, empty)
        };
        let gone = old.by_id.len();
        old.count.get().fetch_sub(gone, Ordering::Relaxed);
        drop(looped);
    }

    /// Reset the table — wipe its entries.
    #[doc(hidden)]
    pub fn __reset_for_test(&self) {
        self.clear();
    }
}

static CT: Conntrack = Conntrack::counted(0, Count::Initial, sysctl::Namespace::Initial);
static CT6: Conntrack<[u8; 16]> = Conntrack::counted(0, Count::Initial, sysctl::Namespace::Initial);

pub fn ct() -> &'static Conntrack {
    &CT
}

/// `nf_ct_kill`: end the flow of `ct` in network namespace `net_ns_id`.
pub(super) fn end(net_ns_id: u64, ct: &CtRef) {
    let id = ct.id();
    if net_ns_id == 0 {
        CT.kill(id);
    } else if let Some(ns) = super::namespace::lookup(net_ns_id) {
        ns.conntrack.kill(id);
    }
}

/// Reset the global table — test-only.
#[doc(hidden)]
pub fn __reset_for_test() {
    CT.__reset_for_test();
    CT6.__reset_for_test();
}

/// Snapshot of one conntrack entry for `/proc/net/nf_conntrack`.
/// Linux's `ct_seq_show` emits one line per entry; we copy minimal
/// data out of the locked entry so the render loop doesn't hold
/// the table's lock.
#[derive(Clone, Debug)]
pub struct ConntrackSnapshot<A = [u8; 4]> {
    pub id: u64,
    pub l3proto: &'static str,
    pub l3proto_num: u8,
    pub l4proto: &'static str,
    pub l4proto_num: u8,
    pub timeout: u32,
    /// The state of a TCP connection; empty for any other flow.
    pub state: &'static str,
    /// What there is to say about a TCP connection beyond that.
    pub tcp: Option<TcpSnapshot>,
    pub orig_src: A,
    pub orig_dst: A,
    pub orig_sport: u16,
    pub orig_dport: u16,
    pub reply_src: A,
    pub reply_dst: A,
    pub reply_sport: u16,
    pub reply_dport: u16,
    pub seen_reply: bool,
    pub assured: bool,
    pub use_count: u32,
}

/// `CTA_PROTOINFO_TCP`: of the side that opened the connection, then of the
/// other.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TcpSnapshot {
    /// `enum tcp_conntrack`.
    pub state: u8,
    pub scale: [u8; 2],
    /// `IP_CT_TCP_FLAG_*`.
    pub flags: [u8; 2],
}

/// Snapshot every tracked flow for `/proc/net/nf_conntrack`.
pub fn snapshot() -> alloc::vec::Vec<ConntrackSnapshot> {
    snapshot_in(0)
}

pub fn snapshot_in(net_ns_id: u64) -> alloc::vec::Vec<ConntrackSnapshot> {
    if net_ns_id == 0 {
        return snapshot_from(&CT);
    }
    // A listing makes no state for a namespace that has none.
    super::namespace::lookup(net_ns_id)
        .map(|ns| snapshot_from(&ns.conntrack))
        .unwrap_or_default()
}

/// `nf_conntrack_count`: how many flows namespace `net_ns_id` tracks, IPv4 and
/// IPv6 together.
pub fn count_in(net_ns_id: u64) -> usize {
    if net_ns_id == 0 {
        return CT.len() + CT6.len();
    }
    super::namespace::lookup(net_ns_id).map_or(0, |ns| ns.conntrack.len() + ns.conntrack6.len())
}

/// [`snapshot_in`] of the flows of IPv6 packets.
pub fn snapshot6_in(net_ns_id: u64) -> alloc::vec::Vec<ConntrackSnapshot<[u8; 16]>> {
    if net_ns_id == 0 {
        return snapshot_from(&CT6);
    }
    super::namespace::lookup(net_ns_id)
        .map(|ns| snapshot_from(&ns.conntrack6))
        .unwrap_or_default()
}

fn snapshot_from<A: Address>(table: &Conntrack<A>) -> alloc::vec::Vec<ConntrackSnapshot<A>> {
    let mut out = alloc::vec::Vec::new();
    let mut next = 0;
    while let Some(mut flows) = page(table, &mut next) {
        out.append(&mut flows);
    }
    out
}

/// The flows among the next few entries, from number `next` on, which is moved
/// behind them; packets wait for the table's lock. `None` behind the last.
fn page<A: Address>(
    table: &Conntrack<A>,
    next: &mut u64,
) -> Option<alloc::vec::Vec<ConntrackSnapshot<A>>> {
    let now = narf_scheduler::narf_time::monotonic_ns();
    let entries: alloc::vec::Vec<_> = table
        .flows
        .lock()
        .by_id
        .range(*next..)
        .take(64)
        .map(|(id, entry)| (*id, entry.clone()))
        .collect();
    *next = entries.last()?.0 + 1;
    let flows = entries.iter().filter_map(|(_, entry)| {
        let e = entry.lock();
        let use_count = Arc::strong_count(entry) as u32;
        (e.expires_at_ns > now && !e.clash).then(|| snapshot_entry(&e, now, use_count))
    });
    Some(flows.collect())
}

/// [`page`] of the IPv4 flows of namespace `net_ns_id`.
pub(crate) fn page_in(
    net_ns_id: u64,
    next: &mut u64,
) -> Option<alloc::vec::Vec<ConntrackSnapshot>> {
    if net_ns_id == 0 {
        return page(&CT, next);
    }
    page(&super::namespace::lookup(net_ns_id)?.conntrack, next)
}

/// [`page`] of its IPv6 flows.
pub(crate) fn page6_in(
    net_ns_id: u64,
    next: &mut u64,
) -> Option<alloc::vec::Vec<ConntrackSnapshot<[u8; 16]>>> {
    if net_ns_id == 0 {
        return page(&CT6, next);
    }
    page(&super::namespace::lookup(net_ns_id)?.conntrack6, next)
}

/// The IPv4 flow of namespace `net_ns_id` with tuple `t` in either direction
/// (`nf_conntrack_find_get`).
pub(crate) fn find_in(net_ns_id: u64, t: &Tuple) -> Option<ConntrackSnapshot> {
    if net_ns_id == 0 {
        return CT.snapshot_of(t);
    }
    super::namespace::lookup(net_ns_id)?
        .conntrack
        .snapshot_of(t)
}

/// [`find_in`] for an IPv6 flow.
pub(crate) fn find6_in(net_ns_id: u64, t: &Tuple<[u8; 16]>) -> Option<ConntrackSnapshot<[u8; 16]>> {
    if net_ns_id == 0 {
        return CT6.snapshot_of(t);
    }
    super::namespace::lookup(net_ns_id)?
        .conntrack6
        .snapshot_of(t)
}

fn snapshot_entry<A: Address>(
    e: &ConntrackEntry<A>,
    now: u64,
    use_count: u32,
) -> ConntrackSnapshot<A> {
    let l4_num = e.original.proto;
    // `l4proto_name`.
    let l4_name = match L4Proto::from_u8(l4_num) {
        L4Proto::Tcp => "tcp",
        L4Proto::Udp => "udp",
        L4Proto::Icmp => "icmp",
        L4Proto::Other(ICMPV6) => "icmpv6",
        L4Proto::Other(47) => "gre",
        L4Proto::Other(132) => "sctp",
        L4Proto::Other(_) => "unknown",
    };
    let tcp = e.tcp.as_ref().map(|tcp| TcpSnapshot {
        state: tcp.state as u8,
        scale: tcp.seen.map(|peer| peer.scale),
        flags: tcp.seen.map(|peer| peer.flags),
    });
    let timeout = (e.expires_at_ns.saturating_sub(now) / 1_000_000_000) as u32;
    ConntrackSnapshot {
        id: e.id,
        l3proto: A::FAMILY.0,
        l3proto_num: A::FAMILY.1,
        l4proto: l4_name,
        l4proto_num: l4_num,
        timeout,
        state: e.tcp.as_ref().map_or("", |tcp| tcp.state.name()),
        tcp,
        orig_src: e.original.src_ip,
        orig_dst: e.original.dst_ip,
        orig_sport: e.original.src_port,
        orig_dport: e.original.dst_port,
        reply_src: e.reply.src_ip,
        reply_dst: e.reply.dst_ip,
        reply_sport: e.reply.src_port,
        reply_dport: e.reply.dst_port,
        seen_reply: e.seen_reply,
        assured: e.assured,
        use_count,
    }
}

/// `NR_ICMP_TYPES`: the highest ICMP type there is. Others are discarded
/// (RFC 1122, 3.2.2).
const NR_ICMP_TYPES: u8 = 18;

/// `tcp_error`, `udp_error` and the beginning of `nf_conntrack_icmpv4_error` and
/// `nf_conntrack_icmpv6_error`: whether the transport header of a packet with
/// `tuple`, at the beginning of `body`, is no good. That of TCP was read already
/// ([`Segment::parse`]). Unless `summed` says that its checksum is known to be
/// right, that is summed up, and `summed` set when it is.
fn is_malformed<A: Address>(tuple: &Tuple<A>, body: &[u8], summed: &mut bool) -> bool {
    match L4Proto::from_u8(tuple.proto) {
        L4Proto::Tcp => {}
        L4Proto::Udp => {
            if body.len() < 8 {
                return true;
            }
            let len = usize::from(u16::from_be_bytes([body[4], body[5]]));
            if len > body.len() || len < 8 {
                return true;
            }
            // Sent without a checksum.
            if body[6..8] == [0, 0] {
                return false;
            }
        }
        L4Proto::Icmp => {
            if body.len() < 8 || body[0] > NR_ICMP_TYPES {
                return true;
            }
        }
        L4Proto::Other(ICMPV6) => {
            if body.len() < 8 {
                return true;
            }
        }
        L4Proto::Other(_) => return false,
    }
    if !*summed {
        *summed = A::checksum(tuple, body) == 0;
        return !*summed;
    }
    false
}

/// Whether a packet is one that has no connection by design (`noct_valid_new` in
/// `nf_conntrack_icmpv6_error`): multicast listener, neighbour and multicast router
/// discovery.
fn is_untracked(tuple: &Tuple<impl Address>) -> bool {
    tuple.proto == ICMPV6 && matches!(tuple.src_port >> 8, 130..=136 | 143 | 151 | 152)
}

/// [`is_untracked`] of an IPv6 packet. `ct state` is `untracked` for it.
pub(super) fn is_untracked_ipv6(packet: &[u8]) -> bool {
    <[u8; 16]>::tuple(packet).is_some_and(|tuple| is_untracked(&tuple))
}

/// What a protocol's tracker makes of a packet of a flow.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(super) enum Outcome {
    /// The packet is the flow's.
    Accept,
    /// The same, and the flow is over with it.
    Last,
    /// The packet is not the flow's.
    Invalid,
    /// `-NF_REPEAT`: the packet begins a new connection in place of the flow,
    /// which has ended.
    Reopen,
}

/// `nf_conntrack_handle_packet`.
fn handle_packet<A: Address>(
    e: &mut ConntrackEntry<A>,
    segment: Option<&Segment<'_>>,
    reply: bool,
    sysctl: &Tunables,
    now_ns: u64,
) -> Outcome {
    if let Some(segment) = segment {
        return tcp::packet(e, segment, reply, sysctl, now_ns);
    }
    match L4Proto::from_u8(e.original.proto) {
        // `nf_conntrack_udp_refresh_unreplied`.
        L4Proto::Udp if e.clash && reply => return Outcome::Last,
        L4Proto::Udp => e.udp_packet(sysctl, now_ns),
        L4Proto::Icmp => e.refresh(timeout_ns(&sysctl.icmp), now_ns),
        L4Proto::Other(ICMPV6) => e.refresh(timeout_ns(&sysctl.icmpv6), now_ns),
        // `generic_packet`, for what has no tracker of its own, SCTP and GRE
        // included.
        L4Proto::Tcp | L4Proto::Other(_) => e.refresh(timeout_ns(&sysctl.generic), now_ns),
    }
    Outcome::Accept
}

/// Where a packet is tracked.
struct Tracker<'a, A> {
    table: &'a Conntrack<A>,
    /// The [`Conntrack::make_room`] of the namespace's other table.
    other: &'a dyn Fn(u64) -> bool,
    /// How often something in the namespace began to need tracking.
    starts: u32,
}

impl<A: Address> Tracker<'_, A> {
    /// [`Conntrack::has_room`], for which either table may give up a flow
    /// (`early_drop`).
    fn has_room(&self, now_ns: u64) -> bool {
        self.table.has_room(now_ns) || ((self.other)(now_ns) && self.table.has_room(now_ns))
    }
}

/// `nf_conntrack_in`: find the flow that the packet is of, which it keeps
/// ([`PktCtx::ct`]) for the hooks after this, and note the packet in it. A
/// packet that is of no flow and may begin none is left without one.
fn track<A: Address>(tracker: &Tracker<'_, A>, ctx: &mut PktCtx<'_>) -> Verdict {
    // Tracked before it went to loopback, or by an earlier hook.
    if A::flow(ctx).is_some() {
        return Verdict::Accept;
    }
    // Nothing checks what this host sends.
    let check = ctx.hook == HookPoint::PreRouting
        && tracker.table.sysctl.checksum.load(Ordering::Relaxed) != 0
        && !ctx.csum_unnecessary;
    let mut summed = !check;
    match flow_of(tracker, ctx.packet(), &mut summed) {
        Ok(ct) => {
            *A::flow(ctx) = ct;
            // Nobody has to sum it up again (`nf_ip_checksum`).
            ctx.csum_unnecessary |= check && summed;
            Verdict::Accept
        }
        Err(verdict) => verdict,
    }
}

/// The packet that an ICMP or ICMPv6 message of a packet with `tuple` reports on,
/// which it quotes (`icmp_is_err`, `nf_conntrack_icmpv6_error`). `packet` has the
/// message, `body`, behind its headers.
fn quoted<'a, A: Address>(packet: &[u8], tuple: &Tuple<A>, body: &'a [u8]) -> Option<&'a [u8]> {
    let header = match (A::FAMILY.1, tuple.proto, tuple.src_port.to_be_bytes()) {
        (NFPROTO_IPV4, 1, [3 | 4 | 5 | 11 | 12, _]) => 8,
        (NFPROTO_IPV6, ICMPV6, [0..=127, _]) => 8,
        (NFPROTO_IPV6, ICMPV6, [137, 0]) if quotes_in_redirect(packet, body) => 48,
        _ => return None,
    };
    body.get(header..)
}

/// `nf_conntrack_icmpv6_redirect`: whether an ICMPv6 Redirect, `body`, comes from a
/// router on the link and has the packet it is about as its first option
/// (`ND_OPT_REDIRECT_HDR`).
fn quotes_in_redirect(packet: &[u8], body: &[u8]) -> bool {
    let from_link = packet.get(7) == Some(&255)
        && matches!(packet.get(8..10), Some([0xfe, second]) if second & 0xc0 == 0x80);
    from_link && matches!(body.get(40..42), Some([4, length]) if *length != 0)
}

fn flow_of<A: Address>(
    tracker: &Tracker<'_, A>,
    packet: &[u8],
    summed: &mut bool,
) -> Result<Option<CtRef<A>>, Verdict> {
    let table = tracker.table;
    if A::is_part(packet) {
        return Ok(None);
    }
    let packet = A::datagram(packet);
    let l4 = A::transport(packet).and_then(|(_, l4, _)| packet.get(l4..));
    let (Some(body), Some(tuple)) = (l4, A::tuple(packet)) else {
        return Ok(None);
    };
    let segment = if L4Proto::from_u8(tuple.proto) == L4Proto::Tcp {
        let Some(segment) = Segment::parse(body) else {
            return Ok(None);
        };
        Some(segment)
    } else {
        None
    };
    if is_malformed(&tuple, body, summed) || is_untracked(&tuple) {
        return Ok(None);
    }
    let now = narf_scheduler::narf_time::monotonic_ns();
    if let Some(quoted) = quoted(packet, &tuple, body) {
        return Ok(related(table, quoted, &tuple, now));
    }
    loop {
        // `resolve_normal_ct`.
        let (flow, unconfirmed) = match table.find(&tuple, now) {
            Some(flow) => (flow, false),
            // The filters do not see it (`init_conntrack`).
            None if !tracker.has_room(now) => {
                report_full();
                return Err(Verdict::Drop);
            }
            None => match table.begin(tuple, segment.as_ref(), now) {
                Some(flow) => (flow, true),
                None => return Ok(None),
            },
        };
        let mut e = flow.lock();
        // Packets of the flow may have passed that were not seen
        // (`nf_ct_tcp_fixup`).
        if e.starts != tracker.starts {
            e.starts = tracker.starts;
            if let Some(tcp) = e.tcp.as_mut() {
                tcp.forget_windows();
            }
        }
        let reply = tuple != e.original;
        // Once both sides have sent something, every packet is of an
        // established connection.
        let state = if reply || e.seen_reply {
            CtState::Established
        } else {
            CtState::New
        };
        let outcome = handle_packet(&mut e, segment.as_ref(), reply, &table.sysctl, now);
        match outcome {
            Outcome::Invalid => return Ok(None),
            Outcome::Accept | Outcome::Last => {
                e.seen_reply |= reply;
                let id = e.id;
                drop(e);
                if outcome == Outcome::Last {
                    table.kill(id);
                }
                return Ok(Some(CtRef {
                    flow,
                    state,
                    reply,
                    unconfirmed,
                }));
            }
            Outcome::Reopen => {
                let id = e.id;
                drop(e);
                if !table.kill(id) {
                    return Err(Verdict::Drop);
                }
            }
        }
    }
}

/// `__nf_conntrack_alloc`: a packet is dropped for want of room.
#[cold]
#[inline(never)]
fn report_full() {
    use core::fmt::Write as _;
    if crate::ip_local::net_ratelimit() {
        let _ = writeln!(
            narf_console::PriorityWriter::<4>,
            "nf_conntrack: nf_conntrack: table full, dropping packet"
        );
    }
}

/// `nf_conntrack_inet_error`: the flow that an ICMP error reports on, which
/// is that of the packet it quotes. `outer` is the tuple of the error itself.
fn related<A: Address>(
    table: &Conntrack<A>,
    quoted: &[u8],
    outer: &Tuple<A>,
    now_ns: u64,
) -> Option<CtRef<A>> {
    let (_, _, later_fragment) = A::transport(quoted)?;
    if later_fragment {
        return None;
    }
    let quoted = A::tuple(quoted)?;
    // The error goes to the sender of the packet it quotes, the way an answer
    // to that packet goes.
    if quoted.src_ip != outer.dst_ip {
        return None;
    }
    let answer = quoted.invert();
    let flow = table.find(&answer, now_ns)?;
    let reply = flow.lock().original != answer;
    Some(CtRef {
        flow,
        state: CtState::Related,
        reply,
        unconfirmed: false,
    })
}

/// What a namespace has of tracking, and of what needs it.
struct State<'a> {
    filter: &'a Filter,
    nat: &'a Nat,
    ipv4: &'a Conntrack,
    ipv6: &'a Conntrack<[u8; 16]>,
}

impl<'a> State<'a> {
    fn initial() -> Self {
        Self {
            filter: super::filter::filter(),
            nat: super::nat::nat(),
            ipv4: &CT,
            ipv6: &CT6,
        }
    }

    fn of(ns: &'a NetfilterNamespace) -> Self {
        Self {
            filter: &ns.filter,
            nat: &ns.nat,
            ipv4: &ns.conntrack,
            ipv6: &ns.conntrack6,
        }
    }

    /// Whether anything needs the connections of packets of `l3` tracked: a rule
    /// that reads their state or, for IPv4, an address translation
    /// (`nf_ct_netns_get`).
    fn is_used(&self, l3: L3Proto) -> bool {
        match l3 {
            L3Proto::Ipv4 => self.filter.uses_conntrack(NFPROTO_IPV4) || self.nat.has_rules(),
            L3Proto::Ipv6 => self.filter.uses_conntrack(NFPROTO_IPV6),
        }
    }

    /// Run `ipv4` or `ipv6` where the packet of `ctx` is tracked.
    fn at(
        &self,
        ctx: &mut PktCtx<'_>,
        ipv4: fn(&Tracker<'_, [u8; 4]>, &mut PktCtx<'_>) -> Verdict,
        ipv6: fn(&Tracker<'_, [u8; 16]>, &mut PktCtx<'_>) -> Verdict,
    ) -> Verdict {
        match ctx.l3_proto {
            L3Proto::Ipv4 => {
                let starts = self.filter.conntrack_starts(NFPROTO_IPV4);
                let tracker = Tracker {
                    table: self.ipv4,
                    other: &|now| self.ipv6.make_room(now),
                    starts: starts.wrapping_add(self.nat.starts()),
                };
                ipv4(&tracker, ctx)
            }
            L3Proto::Ipv6 => {
                let tracker = Tracker {
                    table: self.ipv6,
                    other: &|now| self.ipv4.make_room(now),
                    starts: self.filter.conntrack_starts(NFPROTO_IPV6),
                };
                ipv6(&tracker, ctx)
            }
        }
    }

    fn track(&self, ctx: &mut PktCtx<'_>) -> Verdict {
        self.at(ctx, track, track)
    }

    fn confirm(&self, ctx: &mut PktCtx<'_>) -> Verdict {
        self.at(ctx, confirm, confirm)
    }
}

/// Run `f` on the state of the packet's namespace, if it has any.
fn with_state(ctx: &mut PktCtx<'_>, f: fn(&State<'_>, &mut PktCtx<'_>) -> Verdict) -> Verdict {
    if ctx.net_ns_id == 0 {
        return f(&State::initial(), ctx);
    }
    match ctx.netfilter() {
        Some(ns) => f(&State::of(&ns), ctx),
        None => Verdict::Accept,
    }
}

/// `f` of the state of namespace `net_ns_id` if packets of `l3` are tracked there.
fn where_used<R>(
    net_ns_id: u64,
    l3: L3Proto,
    f: impl FnOnce(&State<'_>) -> Option<R>,
) -> Option<R> {
    let used = |state: State<'_>| if state.is_used(l3) { f(&state) } else { None };
    if net_ns_id == 0 {
        return used(State::initial());
    }
    let ns = super::namespace::lookup(net_ns_id)?;
    used(State::of(&ns))
}

/// The flow that a packet which arrives on loopback in namespace `net_ns_id`
/// was sent as a packet of.
pub(crate) fn looped(net_ns_id: u64, packet: &[u8]) -> Option<CtRef> {
    where_used(net_ns_id, L3Proto::Ipv4, |state| state.ipv4.loop_in(packet))
}

/// [`looped`] for an IPv6 packet.
pub(crate) fn looped6(net_ns_id: u64, packet: &[u8]) -> Option<CtRef<[u8; 16]>> {
    where_used(net_ns_id, L3Proto::Ipv6, |state| state.ipv6.loop_in(packet))
}

/// Whether anything in namespace `net_ns_id` needs the IPv4 flows tracked.
pub(crate) fn in_use(net_ns_id: u64) -> bool {
    where_used(net_ns_id, L3Proto::Ipv4, |_| Some(())).is_some()
}

/// [`in_use`] for the IPv6 flows.
pub(super) fn in_use6(net_ns_id: u64) -> bool {
    where_used(net_ns_id, L3Proto::Ipv6, |_| Some(())).is_some()
}

/// PRE_ROUTING, `ipv4_conntrack_defrag`: a flow is known by its ports, which
/// only the first fragment of a datagram has. So the fragments wait here for
/// the last one, which goes on as the whole datagram.
/// [`crate::icmp_sock::raw::send`] does the same for LOCAL_OUT, where nothing
/// else sends fragments.
fn defrag(ctx: &mut PktCtx<'_>) -> Verdict {
    if ctx.l3_proto != L3Proto::Ipv4
        || !ip_fragment::is_fragment(ctx.packet())
        || !in_use(ctx.net_ns_id)
    {
        return Verdict::Accept;
    }
    let whole = ip_fragment::ip_defrag_user(
        ctx.net_ns_id,
        DefragUser::ConntrackIn,
        ctx.iface_in,
        ctx.packet(),
        ctx.csum_unnecessary,
    );
    match whole {
        Some(whole) => {
            ctx.reassembled(whole);
            Verdict::Accept
        }
        None => Verdict::Stolen,
    }
}

/// Track a packet at once: [`conntrack_in`] and [`conntrack_confirm`] in
/// one, whether or not a rule needs it.
pub fn conntrack_hook(ctx: &mut PktCtx<'_>) -> Verdict {
    tracked(ctx, |_| Verdict::Accept)
}

/// Run `hook` on a packet between [`conntrack_in`] and [`conntrack_confirm`],
/// whether or not a rule needs tracking.
pub(crate) fn tracked(ctx: &mut PktCtx<'_>, hook: super::HookFn) -> Verdict {
    let namespace = match ctx.net_ns_id {
        0 => None,
        id => Some(super::namespace::get(id)),
    };
    let state = namespace.as_deref().map_or_else(State::initial, State::of);
    let mut verdict = state.track(ctx);
    if verdict == Verdict::Accept {
        verdict = hook(ctx);
    }
    if verdict == Verdict::Accept {
        verdict = state.confirm(ctx);
    }
    verdict
}

/// PRE_ROUTING and LOCAL_OUT: note the packet in the flow it belongs to.
pub(crate) fn conntrack_in(ctx: &mut PktCtx<'_>) -> Verdict {
    with_state(ctx, |state, ctx| {
        if state.is_used(ctx.l3_proto) {
            state.track(ctx)
        } else {
            Verdict::Accept
        }
    })
}

/// LOCAL_IN and POST_ROUTING, after every filter (`nf_confirm`): a flow whose
/// first packet got this far is in the table from now on. A packet that was
/// dropped leaves none.
fn conntrack_confirm(ctx: &mut PktCtx<'_>) -> Verdict {
    let loops = ctx.hook == HookPoint::PostRouting && ctx.iface_out == "lo";
    let has_to = match ctx.l3_proto {
        L3Proto::Ipv4 => ctx.ct.as_ref().is_some_and(|ct| ct.unconfirmed || loops),
        L3Proto::Ipv6 => ctx.ct6.as_ref().is_some_and(|ct| ct.unconfirmed || loops),
    };
    if !has_to {
        return Verdict::Accept;
    }
    with_state(ctx, |state, ctx| state.confirm(ctx))
}

fn confirm<A: Address>(tracker: &Tracker<'_, A>, ctx: &mut PktCtx<'_>) -> Verdict {
    let table = tracker.table;
    let loops = ctx.hook == HookPoint::PostRouting && ctx.iface_out == "lo";
    let Some(ct) = A::flow(ctx) else {
        return Verdict::Accept;
    };
    if ct.unconfirmed {
        let now = narf_scheduler::narf_time::monotonic_ns();
        match table.insert(&ct.flow, now, tracker.other) {
            Ok(()) => {}
            Err(Refused::Known(known)) => {
                match table.resolve_clash(known, &ct.flow, now, tracker.other) {
                    Some(flow) => ct.flow = flow,
                    None => return Verdict::Drop,
                }
            }
            Err(Refused::Full) => return Verdict::Drop,
        }
        ct.unconfirmed = false;
    }
    if loops {
        let ct = ct.clone();
        table.loop_out(ctx.packet(), ct);
    }
    Verdict::Accept
}

/// Register reassembly at PRE_ROUTING with [`NF_IP_PRI_CONNTRACK_DEFRAG`], the
/// conntrack hooks at PRE_ROUTING and LOCAL_OUT with [`NF_IP_PRI_CONNTRACK`],
/// and at LOCAL_IN and POST_ROUTING last (`NF_IP_PRI_CONNTRACK_CONFIRM`).
pub fn register_default_hooks() {
    super::nf_register_hook(HookPoint::PreRouting, NF_IP_PRI_CONNTRACK_DEFRAG, defrag);
    super::nf_register_hook(HookPoint::PreRouting, NF_IP_PRI_CONNTRACK, conntrack_in);
    super::nf_register_hook(HookPoint::LocalOut, NF_IP_PRI_CONNTRACK, conntrack_in);
    super::nf_register_hook(HookPoint::LocalIn, i32::MAX, conntrack_confirm);
    super::nf_register_hook(HookPoint::PostRouting, i32::MAX, conntrack_confirm);
}
