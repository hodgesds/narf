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
//! ([`conntrack_confirm`]). The table is bounded by `nf_conntrack_max`, sized
//! by RAM. The map is keyed by the tuple in *both* directions (original and
//! reply), so lookup from either side finds the same entry — matches
//! `__nf_conntrack_find()` in `net/netfilter/nf_conntrack_core.c:790`.

use alloc::collections::{BTreeMap, BTreeSet, VecDeque};
use alloc::sync::Arc;
use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};

use narf_lib::sync::IrqSafeSpinLock;
use narf_lib::sysctl::conntrack::{self as sysctl, timeout_ns, Tunables};

use super::{
    ipv4_datagram, ipv4_l4_offset, parse_tuple_ipv4, HookPoint, L4Proto, PktCtx, Tuple, Verdict,
    IPV4_OFF_DST, IPV4_OFF_PROTO, IPV4_OFF_SRC,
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
type Flow = Arc<IrqSafeSpinLock<ConntrackEntry>>;

/// `skb->_nfct`: the flow that a packet is of, and how it is
/// (`enum ip_conntrack_info`).
#[derive(Clone, Debug)]
pub struct CtRef {
    flow: Flow,
    state: CtState,
    /// `IP_CT_IS_REPLY`: the packet goes to the flow's originator.
    reply: bool,
    /// The packet is the flow's first and the table does not have the flow
    /// yet (`IPS_CONFIRMED` is clear).
    unconfirmed: bool,
}

impl CtRef {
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
    pub(super) fn tuples(&self) -> (Tuple, Tuple) {
        tuples(&self.flow)
    }

    /// `nf_conntrack_alter_reply`: the answers look like `reply`. Only while the
    /// table does not have the flow yet.
    pub(super) fn set_reply(&self, reply: Tuple) {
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
fn tuples(flow: &Flow) -> (Tuple, Tuple) {
    let flow = flow.lock();
    (flow.original, flow.reply)
}

/// `allow_clash` of `struct nf_conntrack_l4proto`: whether packets of protocol
/// `proto` that begin one flow at once may all pass.
fn may_clash(proto: u8) -> bool {
    !matches!(L4Proto::from_u8(proto), L4Proto::Tcp | L4Proto::Icmp)
}

/// Who sends the first packets of flows: address, port or ICMP identifier, and
/// protocol.
type Source = ([u8; 4], u16, u8);

/// The source of a flow whose original tuple is `tuple` (`hash_by_src`).
fn source(tuple: &Tuple) -> Source {
    let port = match L4Proto::from_u8(tuple.proto) {
        L4Proto::Icmp => tuple.dst_port,
        _ => tuple.src_port,
    };
    (tuple.src_ip, port, tuple.proto)
}

/// One tracked flow.
#[derive(Debug)]
pub struct ConntrackEntry {
    pub id: u64,
    /// Tuple in the original direction (the SYN sender's view).
    pub original: Tuple,
    /// Tuple in the reply direction. After NAT this differs from
    /// `original.invert()`.
    pub reply: Tuple,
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
    /// [`Conntrack::rests`] when the flow's last packet was seen.
    rests: u32,
    /// `IPS_NAT_CLASH`: another flow has the original tuple, and the table
    /// knows this one by its reply alone, for a second or until that comes.
    clash: bool,
    /// `nat->masq_index`: the device whose address a masqueraded flow has.
    masquerade: Option<Device>,
}

impl ConntrackEntry {
    fn new(
        id: u64,
        original: Tuple,
        tcp: Option<TcpTrack>,
        sysctl: &Tunables,
        now_ns: u64,
    ) -> Self {
        let timeout = match L4Proto::from_u8(original.proto) {
            L4Proto::Tcp => &sysctl.tcp_syn_sent,
            L4Proto::Udp => &sysctl.udp,
            L4Proto::Icmp => &sysctl.icmp,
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
            rests: 0,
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

/// The flows of a table, under its one lock (then an entry's).
#[derive(Debug)]
struct Flows {
    /// Tuple → Entry id. Both `original` and `reply` tuples are keyed
    /// to the same id so a lookup from either side finds the flow.
    by_tuple: BTreeMap<Tuple, u64>,
    /// Entry storage, oldest flow first.
    by_id: BTreeMap<u64, Flow>,
    /// The ids of the flows whose source is translated (`nf_nat_bysource`).
    by_source: BTreeSet<(Source, u64)>,
    /// Where the next [`Self::sweep`] begins.
    cursor: u64,
}

/// A packet that left through loopback, by which it is known again when it
/// arrives, and its flow.
#[derive(Debug)]
struct Looped {
    key: LoopKey,
    ct: CtRef,
}

/// Length and identification, protocol, addresses, and what is of the
/// transport header before TCP's checksum.
type LoopKey = [u8; 29];

fn loop_key(packet: &[u8]) -> Option<LoopKey> {
    let l4 = ipv4_l4_offset(packet)?;
    let mut key = [0; 29];
    key[..4].copy_from_slice(&packet[2..6]);
    key[4] = packet[IPV4_OFF_PROTO];
    key[5..13].copy_from_slice(&packet[IPV4_OFF_SRC..IPV4_OFF_DST + 4]);
    for (to, from) in key[13..].iter_mut().zip(&packet[l4..]) {
        *to = *from;
    }
    Some(key)
}

/// Why a flow does not get into the table.
enum Refused {
    /// The table is full.
    Full,
    /// Another flow has one of its tuples.
    Known(Flow),
}

impl Flows {
    const fn new() -> Self {
        Self {
            by_tuple: BTreeMap::new(),
            by_id: BTreeMap::new(),
            by_source: BTreeSet::new(),
            cursor: 0,
        }
    }

    /// The flow that `tuple` is of. One that has expired goes
    /// (`nf_ct_gc_expired`).
    fn find(&mut self, tuple: &Tuple, now_ns: u64) -> Option<Flow> {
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
    /// table holds `max`, one more that is not assured or is ending: the one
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
        if self.by_id.len() >= max {
            if let Some((_, id)) = spare {
                self.remove(id);
            }
        }
    }
}

/// Connection-tracking table.
#[derive(Debug)]
pub struct Conntrack {
    flows: IrqSafeSpinLock<Flows>,
    /// The id of the next flow.
    next_id: AtomicU64,
    /// The latest packets to leave through loopback, oldest first.
    looped: IrqSafeSpinLock<VecDeque<Looped>>,
    /// Hard cap on simultaneous entries; 0 is `nf_conntrack_max`.
    max_entries: usize,
    /// The timeouts and switches of the table's network namespace.
    sysctl: sysctl::Namespace,
    /// Whether packets are tracked at present.
    tracking: AtomicBool,
    /// How often packets passed without, after some were tracked.
    rests: AtomicU32,
}

impl Conntrack {
    pub const fn new(max_entries: usize) -> Self {
        Self {
            flows: IrqSafeSpinLock::new(Flows::new()),
            next_id: AtomicU64::new(1),
            looped: IrqSafeSpinLock::new(VecDeque::new()),
            max_entries,
            sysctl: sysctl::Namespace::Initial,
            tracking: AtomicBool::new(false),
            rests: AtomicU32::new(0),
        }
    }

    /// A table bounded by `nf_conntrack_max`.
    pub const fn sized_by_ram() -> Self {
        Self::new(0)
    }

    /// The table of network namespace `net_ns_id`, bounded by
    /// `nf_conntrack_max` and with the namespace's own timeouts.
    pub(super) fn of_namespace(net_ns_id: u64) -> Self {
        Self {
            sysctl: sysctl::of(net_ns_id),
            ..Self::sized_by_ram()
        }
    }

    /// Look up an entry by tuple. Honors both original and reply
    /// directions — matches `__nf_conntrack_find()`.
    pub fn lookup(&self, t: &Tuple) -> Option<Flow> {
        let flows = self.flows.lock();
        let id = flows.by_tuple.get(t)?;
        flows.by_id.get(id).cloned()
    }

    /// [`Self::lookup`] of a flow that has not expired
    /// (`nf_conntrack_find_get`).
    fn find(&self, t: &Tuple, now_ns: u64) -> Option<Flow> {
        self.flows.lock().find(t, now_ns)
    }

    /// A packet passes that is not tracked, as nothing needs that at present.
    fn rest(&self) {
        // Only the first one writes.
        if self.tracking.load(Ordering::Relaxed) && self.tracking.swap(false, Ordering::Relaxed) {
            self.rests.fetch_add(1, Ordering::Relaxed);
        }
    }

    /// `nf_nat_used_tuple_new`: whether `reply` is already a tuple of another flow
    /// than the one that begins with a packet of `original`. Two first packets of
    /// that one at once, or one from each side, are no clash: they share the flow
    /// ([`Self::resolve_clash`]).
    pub(super) fn is_taken(&self, reply: &Tuple, original: &Tuple, now_ns: u64) -> bool {
        let Some(known) = self.find(reply, now_ns) else {
            return false;
        };
        let known = tuples(&known);
        let from_the_peer = known == (*reply, *original) && may_clash(original.proto);
        known.0 != *original && !from_the_peer
    }

    /// `find_appropriate_src`: the port, or ICMP identifier, that another flow from
    /// the source of `original` leaves `address` from.
    pub(super) fn port_of_source(&self, original: &Tuple, address: [u8; 4]) -> Option<u16> {
        let source = source(original);
        let flows = self.flows.lock();
        flows
            .by_source
            .range((source, 0)..=(source, u64::MAX))
            .take(SWEEP)
            .find_map(|(_, id)| {
                let (_, reply) = tuples(flows.by_id.get(id)?);
                (reply.dst_ip == address).then_some(reply.dst_port)
            })
    }

    /// `nf_nat_used_tuple_harder`: end the translated connection that has `reply`
    /// if it is over and that of `new` may take its place. Whether `reply` is free
    /// then.
    pub(super) fn succeed(&self, reply: &Tuple, new: &CtRef, now_ns: u64) -> bool {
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

    /// `__nf_conntrack_alloc`: whether another flow may begin. In a full table
    /// one that may go makes room for it.
    fn has_room(&self, now_ns: u64) -> bool {
        let max = self.max();
        let mut flows = self.flows.lock();
        if flows.by_id.len() >= max {
            flows.sweep(now_ns, max);
        }
        flows.by_id.len() < max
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
    /// ICMP request (`nf_conntrack_icmp_packet`).
    fn begin(&self, original: Tuple, segment: Option<&Segment<'_>>, now_ns: u64) -> Option<Flow> {
        let tcp = match segment {
            Some(segment) => {
                let loose = self.sysctl.tcp_loose.load(Ordering::Relaxed) != 0;
                Some(TcpTrack::new(segment, loose)?)
            }
            None => None,
        };
        let icmp = original.proto == L4Proto::Icmp.as_u8();
        if icmp && !matches!(original.src_port >> 8, 8 | 13 | 15 | 17) {
            return None;
        }
        Some(self.new_flow(original, tcp, now_ns))
    }

    fn new_flow(&self, original: Tuple, tcp: Option<TcpTrack>, now_ns: u64) -> Flow {
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let mut entry = ConntrackEntry::new(id, original, tcp, &self.sysctl, now_ns);
        entry.rests = self.rests.load(Ordering::Relaxed);
        Arc::new(IrqSafeSpinLock::new(entry))
    }

    /// `__nf_conntrack_confirm`: from now on both tuples of `flow` find it.
    fn insert(&self, flow: &Flow, now_ns: u64) -> Result<(), Refused> {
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
        if flows.by_id.len() >= max {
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
            flows.by_source.insert((source(&original), id));
        }
        flows.by_id.insert(id, flow.clone());
        Ok(())
    }

    /// `nf_ct_resolve_clash`: `known` got into the table with a tuple of `flow`
    /// while the first packet of that was on its way. The flow that the packet is
    /// of now, or `None` when it has to be dropped.
    #[cold]
    fn resolve_clash(&self, known: Flow, flow: &Flow, now_ns: u64) -> Option<Flow> {
        let (original, reply) = tuples(flow);
        if !may_clash(original.proto) {
            return None;
        }
        // `nf_ct_can_merge`: another first packet of the same flow, or one from
        // its other side.
        let other = tuples(&known);
        if other == (original, reply) || other == (reply, original) {
            return Some(known);
        }
        self.insert_reply(flow, now_ns)
    }

    /// `nf_ct_resolve_clash_harder`: the packet was translated in another way than
    /// the one before it. An answer to it finds the flow that is returned, for a
    /// second, and the next packets are those of the other flow. `None` when that
    /// cannot be.
    fn insert_reply(&self, flow: &Flow, now_ns: u64) -> Option<Flow> {
        const LASTS_NS: u64 = 1_000_000_000;
        let max = self.max();
        let mut flows = self.flows.lock();
        let own = tuples(flow);
        if let Some(known) = flows.find(&own.1, now_ns) {
            // One more packet, translated as the one that this flow is there for.
            return (tuples(&known) == own).then_some(known);
        }
        flows.sweep(now_ns, max);
        if flows.by_id.len() >= max {
            return None;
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
        Some(flow.clone())
    }

    /// Insert a new flow originating from `original`. Returns the new
    /// entry's Arc. If a same-tuple entry already exists, returns the
    /// existing one (no double-insert). `None` when the table is full and
    /// no entry nearby may be given up (`__nf_conntrack_alloc`).
    pub fn insert_new(&self, original: Tuple, now_ns: u64) -> Option<Flow> {
        let flow = self.new_flow(original, None, now_ns);
        match self.insert(&flow, now_ns) {
            Ok(()) => Some(flow),
            Err(Refused::Known(known)) => Some(known),
            Err(Refused::Full) => None,
        }
    }

    /// `packet` goes to loopback, where it arrives as the packet of `ct` that
    /// it is (`loopback_xmit` hands on the skb).
    fn loop_out(&self, packet: &[u8], ct: &CtRef) {
        let Some(key) = loop_key(packet) else {
            return;
        };
        let ct = ct.clone();
        let mut looped = self.looped.lock();
        looped.retain(|sent| sent.key != key);
        if looped.len() == LOOPED {
            looped.pop_front();
        }
        looped.push_back(Looped { key, ct });
    }

    /// The flow of a packet that arrives on loopback.
    fn loop_in(&self, packet: &[u8]) -> Option<CtRef> {
        let key = loop_key(packet)?;
        let mut looped = self.looped.lock();
        let at = looped.iter().rposition(|sent| sent.key == key)?;
        looped.remove(at).map(|sent| sent.ct)
    }

    /// Walk every entry's expiry and evict the stale ones. Returns
    /// the number of entries removed.
    pub fn reap_expired(&self, now_ns: u64) -> usize {
        let mut flows = self.flows.lock();
        let stale: alloc::vec::Vec<u64> = flows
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

    /// Reset the table — wipe entries and id counter.
    #[doc(hidden)]
    pub fn __reset_for_test(&self) {
        *self.flows.lock() = Flows::new();
        self.looped.lock().clear();
    }
}

static CT: Conntrack = Conntrack::sized_by_ram();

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
}

/// Snapshot of one conntrack entry for `/proc/net/nf_conntrack`.
/// Linux's `ct_seq_show` emits one line per entry; we copy minimal
/// data out of the locked entry so the render loop doesn't hold
/// the table's lock.
#[derive(Clone, Debug)]
pub struct ConntrackSnapshot {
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
    pub orig_src: [u8; 4],
    pub orig_dst: [u8; 4],
    pub orig_sport: u16,
    pub orig_dport: u16,
    pub reply_src: [u8; 4],
    pub reply_dst: [u8; 4],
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
    super::namespace::lookup(net_ns_id)
        .map_or_else(alloc::vec::Vec::new, |ns| snapshot_from(&ns.conntrack))
}

/// `nf_conntrack_count`: how many flows namespace `net_ns_id` tracks.
pub fn count_in(net_ns_id: u64) -> usize {
    if net_ns_id == 0 {
        return CT.len();
    }
    super::namespace::lookup(net_ns_id).map_or(0, |ns| ns.conntrack.len())
}

fn snapshot_from(table: &Conntrack) -> alloc::vec::Vec<ConntrackSnapshot> {
    let now = narf_scheduler::narf_time::monotonic_ns();
    let mut out = alloc::vec::Vec::new();
    let mut next = 0u64;
    // A few entries at a time: packets wait for the table's lock.
    loop {
        let page: alloc::vec::Vec<_> = table
            .flows
            .lock()
            .by_id
            .range(next..)
            .take(64)
            .map(|(_, entry)| entry.clone())
            .collect();
        if page.is_empty() {
            return out;
        }
        for entry in &page {
            let e = entry.lock();
            next = e.id + 1;
            if e.expires_at_ns > now && !e.clash {
                out.push(snapshot_entry(&e, now, Arc::strong_count(entry) as u32));
            }
        }
    }
}

fn snapshot_entry(e: &ConntrackEntry, now: u64, use_count: u32) -> ConntrackSnapshot {
    let l4_num = e.original.proto;
    // `l4proto_name`, which has no name for the generic tracker.
    let l4_name = match L4Proto::from_u8(l4_num) {
        L4Proto::Tcp => "tcp",
        L4Proto::Udp => "udp",
        L4Proto::Icmp => "icmp",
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
        l3proto: "ipv4",
        l3proto_num: 2,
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

/// `tcp_error`, `udp_error` and the beginning of `nf_conntrack_icmpv4_error`:
/// whether the transport header of `packet`, at `l4`, is no good. That of TCP
/// was read already ([`Segment::parse`]). Unless `summed` says that its checksum
/// is known to be right, that is summed up, and `summed` set when it is.
fn is_malformed(packet: &[u8], l4: usize, summed: &mut bool) -> bool {
    let body = &packet[l4..];
    let proto = L4Proto::from_u8(packet[IPV4_OFF_PROTO]);
    match proto {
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
        L4Proto::Other(_) => return false,
    }
    if !*summed {
        let sum = if proto == L4Proto::Icmp {
            crate::pkt::ip_checksum(body)
        } else {
            let address = |at: usize| [packet[at], packet[at + 1], packet[at + 2], packet[at + 3]];
            crate::pkt_tcp::ipv4_pseudo_checksum_proto(
                address(IPV4_OFF_SRC),
                address(IPV4_OFF_DST),
                proto.as_u8(),
                body,
            )
        };
        *summed = sum == 0;
        return sum != 0;
    }
    false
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
fn handle_packet(
    e: &mut ConntrackEntry,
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
        // `generic_packet`, for what has no tracker of its own, SCTP and GRE
        // included.
        L4Proto::Tcp | L4Proto::Other(_) => e.refresh(timeout_ns(&sysctl.generic), now_ns),
    }
    Outcome::Accept
}

/// `nf_conntrack_in`: find the flow that the packet is of, which it keeps
/// ([`PktCtx::ct`]) for the hooks after this, and note the packet in it. A
/// packet that is of no flow and may begin none is left without one.
fn track(table: &Conntrack, ctx: &mut PktCtx<'_>) -> Verdict {
    // Tracked before it went to loopback, or by an earlier hook.
    if ctx.ct.is_some() {
        return Verdict::Accept;
    }
    if !table.tracking.load(Ordering::Relaxed) {
        table.tracking.store(true, Ordering::Relaxed);
    }
    // Nothing checks what this host sends.
    let check = ctx.hook == HookPoint::PreRouting
        && table.sysctl.checksum.load(Ordering::Relaxed) != 0
        && !ctx.csum_unnecessary;
    let mut summed = !check;
    match flow_of(table, ctx.packet(), &mut summed) {
        Ok(ct) => {
            ctx.ct = ct;
            // Nobody has to sum it up again (`nf_ip_checksum`).
            ctx.csum_unnecessary |= check && summed;
            Verdict::Accept
        }
        Err(verdict) => verdict,
    }
}

fn flow_of(table: &Conntrack, packet: &[u8], summed: &mut bool) -> Result<Option<CtRef>, Verdict> {
    // `ipv4_conntrack_local`: a fragment that is not to be reassembled
    // (`IP_NODEFRAG`).
    if ip_fragment::is_fragment(packet) {
        return Ok(None);
    }
    let packet = ipv4_datagram(packet);
    let (Some(l4), Some(tuple)) = (ipv4_l4_offset(packet), parse_tuple_ipv4(packet)) else {
        return Ok(None);
    };
    let proto = L4Proto::from_u8(tuple.proto);
    let body = &packet[l4..];
    let segment = if proto == L4Proto::Tcp {
        let Some(segment) = Segment::parse(body) else {
            return Ok(None);
        };
        Some(segment)
    } else {
        None
    };
    if is_malformed(packet, l4, summed) {
        return Ok(None);
    }
    let now = narf_scheduler::narf_time::monotonic_ns();
    // `icmp_is_err`.
    if proto == L4Proto::Icmp && matches!(body[0], 3 | 4 | 5 | 11 | 12) {
        return Ok(related(table, &body[8..], &tuple, now));
    }
    loop {
        // `resolve_normal_ct`.
        let (flow, unconfirmed) = match table.find(&tuple, now) {
            Some(flow) => (flow, false),
            // The filters do not see it (`init_conntrack`).
            None if !table.has_room(now) => {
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
        let rests = table.rests.load(Ordering::Relaxed);
        if e.rests != rests {
            e.rests = rests;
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
fn related(table: &Conntrack, quoted: &[u8], outer: &Tuple, now_ns: u64) -> Option<CtRef> {
    if super::ipv4_is_later_fragment(quoted) {
        return None;
    }
    let quoted = parse_tuple_ipv4(quoted)?;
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

/// Run `f` on the table of the packet's namespace if anything there needs
/// connection tracking: a rule that reads its state or an address
/// translation (`nf_ct_netns_get`).
fn if_used(ctx: &mut PktCtx<'_>, f: fn(&Conntrack, &mut PktCtx<'_>) -> Verdict) -> Verdict {
    if ctx.net_ns_id == 0 {
        if super::filter::filter().uses_conntrack() || super::nat::nat().has_rules() {
            return f(&CT, ctx);
        }
        CT.rest();
        return Verdict::Accept;
    }
    let Some(ns) = ctx.netfilter() else {
        return Verdict::Accept;
    };
    if ns.filter.uses_conntrack() || ns.nat.has_rules() {
        return f(&ns.conntrack, ctx);
    }
    ns.conntrack.rest();
    Verdict::Accept
}

/// The flow that a packet which arrives on loopback in namespace `net_ns_id`
/// was sent as a packet of.
pub(crate) fn looped(net_ns_id: u64, packet: &[u8]) -> Option<CtRef> {
    if net_ns_id == 0 {
        return if in_use(0) { CT.loop_in(packet) } else { None };
    }
    let ns = super::namespace::lookup(net_ns_id)?;
    if !ns.filter.uses_conntrack() && !ns.nat.has_rules() {
        return None;
    }
    ns.conntrack.loop_in(packet)
}

/// Whether anything in namespace `net_ns_id` needs connection tracking.
pub(crate) fn in_use(net_ns_id: u64) -> bool {
    if net_ns_id == 0 {
        return super::filter::filter().uses_conntrack() || super::nat::nat().has_rules();
    }
    super::namespace::lookup(net_ns_id)
        .is_some_and(|ns| ns.filter.uses_conntrack() || ns.nat.has_rules())
}

/// PRE_ROUTING, `ipv4_conntrack_defrag`: a flow is known by its ports, which
/// only the first fragment of a datagram has. So the fragments wait here for
/// the last one, which goes on as the whole datagram.
/// [`crate::icmp_sock::raw::send`] does the same for LOCAL_OUT, where nothing
/// else sends fragments.
fn defrag(ctx: &mut PktCtx<'_>) -> Verdict {
    if !ip_fragment::is_fragment(ctx.packet()) || !in_use(ctx.net_ns_id) {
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
    let table = namespace.as_ref().map_or(&CT, |ns| &ns.conntrack);
    let mut verdict = track(table, ctx);
    if verdict == Verdict::Accept {
        verdict = hook(ctx);
    }
    if verdict == Verdict::Accept {
        verdict = confirm(table, ctx);
    }
    verdict
}

/// PRE_ROUTING and LOCAL_OUT: note the packet in the flow it belongs to.
fn conntrack_in(ctx: &mut PktCtx<'_>) -> Verdict {
    if_used(ctx, track)
}

/// LOCAL_IN and POST_ROUTING, after every filter (`nf_confirm`): a flow whose
/// first packet got this far is in the table from now on. A packet that was
/// dropped leaves none.
fn conntrack_confirm(ctx: &mut PktCtx<'_>) -> Verdict {
    let loops = ctx.hook == HookPoint::PostRouting && ctx.iface_out == "lo";
    let has_to = ctx.ct.as_ref().is_some_and(|ct| ct.unconfirmed || loops);
    if !has_to {
        return Verdict::Accept;
    }
    if ctx.net_ns_id == 0 {
        return confirm(&CT, ctx);
    }
    match ctx.netfilter() {
        Some(ns) => confirm(&ns.conntrack, ctx),
        None => Verdict::Accept,
    }
}

fn confirm(table: &Conntrack, ctx: &mut PktCtx<'_>) -> Verdict {
    let Some(ct) = ctx.ct.as_mut() else {
        return Verdict::Accept;
    };
    if ct.unconfirmed {
        let now = narf_scheduler::narf_time::monotonic_ns();
        match table.insert(&ct.flow, now) {
            Ok(()) => {}
            Err(Refused::Known(known)) => match table.resolve_clash(known, &ct.flow, now) {
                Some(flow) => ct.flow = flow,
                None => return Verdict::Drop,
            },
            Err(Refused::Full) => return Verdict::Drop,
        }
        ct.unconfirmed = false;
    }
    if ctx.hook == HookPoint::PostRouting && ctx.iface_out == "lo" {
        if let Some(ct) = &ctx.ct {
            table.loop_out(ctx.packet(), ct);
        }
    }
    Verdict::Accept
}

/// Register reassembly at PRE_ROUTING with priority -400
/// (`NF_IP_PRI_CONNTRACK_DEFRAG`), the conntrack hooks at PRE_ROUTING and
/// LOCAL_OUT with priority -200 (matches `NF_IP_PRI_CONNTRACK` in Linux
/// `include/uapi/linux/netfilter_ipv4.h:51`), and at LOCAL_IN and
/// POST_ROUTING last (`NF_IP_PRI_CONNTRACK_CONFIRM`).
pub fn register_default_hooks() {
    super::nf_register_hook(HookPoint::PreRouting, -400, defrag);
    super::nf_register_hook(HookPoint::PreRouting, -200, conntrack_in);
    super::nf_register_hook(HookPoint::LocalOut, -200, conntrack_in);
    super::nf_register_hook(HookPoint::LocalIn, i32::MAX, conntrack_confirm);
    super::nf_register_hook(HookPoint::PostRouting, i32::MAX, conntrack_confirm);
}
