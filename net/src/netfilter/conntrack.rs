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
//!   TCP tracks a richer state derived from header flags.
//! - An expiry deadline; an entry idle past it is gone.
//!
//! A flow is tracked only in a namespace whose ruleset reads connection
//! state or translates addresses, and gets its entry when its first packet
//! has passed the filters (`nf_conntrack_confirm`). The table is bounded by
//! `nf_conntrack_max`, sized by RAM. The map is keyed by the tuple in
//! *both* directions (original and reply), so lookup from either side finds
//! the same entry — matches `__nf_conntrack_find()` in
//! `net/netfilter/nf_conntrack_core.c:790`.

use alloc::collections::BTreeMap;
use alloc::sync::Arc;
use core::sync::atomic::{AtomicUsize, Ordering};

use narf_lib::sync::IrqSafeSpinLock;
use narf_lib::sysctl::conntrack::{self as sysctl, timeout_ns};

use super::{
    Address, HookPoint, L3Proto, L4Proto, PktCtx, Tuple, Verdict, NFPROTO_IPV4, NFPROTO_IPV6,
    NF_IP_PRI_CONNTRACK, NF_IP_PRI_CONNTRACK_DEFRAG,
};
use crate::ip_fragment::{self, DefragUser};

/// Entries one insertion looks at (`NF_CT_EVICTION_RANGE`).
const SWEEP: usize = 8;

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

/// TCP sub-state — `enum tcp_conntrack` in
/// `net/netfilter/nf_conntrack_proto_tcp.c:24`. Subset that's needed
/// for the NAT path; ignore the SACK/window edge-cases.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum TcpCtState {
    SynSent,
    SynRecv,
    Established,
    FinWait,
    CloseWait,
    LastAck,
    TimeWait,
    Close,
}

/// `IPPROTO_ICMPV6`.
const ICMPV6: u8 = 58;

const TCP_SYN: u8 = 0x02;
const TCP_RST: u8 = 0x04;
const TCP_ACK: u8 = 0x10;
const TCP_FIN: u8 = 0x01;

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

/// One tracked flow.
#[derive(Debug)]
pub struct ConntrackEntry<A = [u8; 4]> {
    pub id: u64,
    /// Tuple in the original direction (the SYN sender's view).
    pub original: Tuple<A>,
    /// Tuple in the reply direction. After NAT this differs from
    /// `original.invert()`.
    pub reply: Tuple<A>,
    /// Coarse state.
    pub state: CtState,
    /// TCP sub-state (only meaningful for TCP flows).
    pub tcp_state: Option<TcpCtState>,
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
}

impl<A: Address> ConntrackEntry<A> {
    fn new(id: u64, original: Tuple<A>, now_ns: u64) -> Self {
        let tcp = L4Proto::from_u8(original.proto) == L4Proto::Tcp;
        let mut entry = Self {
            id,
            original,
            reply: original.invert(),
            state: CtState::New,
            tcp_state: tcp.then_some(TcpCtState::SynSent),
            seen_reply: false,
            assured: false,
            created_ns: now_ns,
            last_seen_ns: now_ns,
            expires_at_ns: now_ns,
        };
        entry.refresh_expiry(now_ns);
        entry
    }

    /// Rewrite `reply` after NAT has decided what the masqueraded
    /// reply tuple looks like.
    pub fn set_nat_reply(&mut self, reply: Tuple<A>) {
        self.reply = reply;
    }

    fn refresh_expiry(&mut self, now_ns: u64) {
        self.last_seen_ns = now_ns;
        let timeout = match (L4Proto::from_u8(self.original.proto), self.tcp_state) {
            (L4Proto::Tcp, Some(state)) => match state {
                TcpCtState::SynSent => &sysctl::TCP_SYN_SENT,
                TcpCtState::SynRecv => &sysctl::TCP_SYN_RECV,
                TcpCtState::Established => &sysctl::TCP_ESTABLISHED,
                TcpCtState::FinWait => &sysctl::TCP_FIN_WAIT,
                TcpCtState::CloseWait => &sysctl::TCP_CLOSE_WAIT,
                TcpCtState::LastAck => &sysctl::TCP_LAST_ACK,
                TcpCtState::TimeWait => &sysctl::TCP_TIME_WAIT,
                TcpCtState::Close => &sysctl::TCP_CLOSE,
            },
            (L4Proto::Tcp, None) => &sysctl::TCP_ESTABLISHED,
            (L4Proto::Udp, _) if self.assured => &sysctl::UDP_STREAM,
            (L4Proto::Udp, _) => &sysctl::UDP,
            (L4Proto::Icmp, _) => &sysctl::ICMP,
            (L4Proto::Other(ICMPV6), _) => &sysctl::ICMPV6,
            (L4Proto::Other(_), _) => &sysctl::GENERIC,
        };
        let mut idle = timeout_ns(timeout);
        // A connection picked up in the middle.
        if self.tcp_state == Some(TcpCtState::Established) && !self.seen_reply {
            idle = idle.min(timeout_ns(&sysctl::TCP_UNACKNOWLEDGED));
        }
        self.expires_at_ns = now_ns + idle;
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
}

/// The flows of a table, under its one lock (then an entry's).
#[derive(Debug)]
struct Flows<A> {
    count: Count,
    /// Tuple → Entry id. Both `original` and `reply` tuples are keyed
    /// to the same id so a lookup from either side finds the flow.
    by_tuple: BTreeMap<Tuple<A>, u64>,
    /// Entry storage, oldest flow first.
    by_id: BTreeMap<u64, Arc<IrqSafeSpinLock<ConntrackEntry<A>>>>,
    next_id: u64,
    /// Where the next [`Self::sweep`] begins.
    cursor: u64,
}

impl<A: Address> Flows<A> {
    const fn new(count: Count) -> Self {
        Self {
            count,
            by_tuple: BTreeMap::new(),
            by_id: BTreeMap::new(),
            next_id: 1,
            cursor: 0,
        }
    }

    fn remove(&mut self, id: u64) {
        let Some(entry) = self.by_id.remove(&id) else {
            return;
        };
        self.count.get().fetch_sub(1, Ordering::Relaxed);
        let (original, reply) = {
            let e = entry.lock();
            (e.original, e.reply)
        };
        for tuple in [original, original.invert(), reply] {
            if self.by_tuple.get(&tuple) == Some(&id) {
                self.by_tuple.remove(&tuple);
            }
        }
    }

    /// Look at the next few entries, dropping the expired ones and, when the
    /// namespace holds `max`, one more that is not assured: the one idle for
    /// longest (`early_drop`, `gc_worker`). Every insertion pays for one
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
            } else if !e.assured && spare.is_none_or(|(seen, _)| e.last_seen_ns < seen) {
                spare = Some((e.last_seen_ns, *id));
            }
        }
        self.cursor = last.map_or(0, |id| id + 1);
        for id in expired.into_iter().flatten() {
            self.remove(id);
        }
        if self.count.get().load(Ordering::Relaxed) >= max {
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
    /// Hard cap on simultaneous entries; 0 is `nf_conntrack_max`.
    max_entries: usize,
}

/// The tables of a namespace for IPv4 and for IPv6 packets, of `max_entries`
/// flows together; 0 is `nf_conntrack_max`.
pub(super) fn tables(max_entries: usize) -> (Conntrack, Conntrack<[u8; 16]>) {
    let count = Count::Of(Arc::default());
    (
        Conntrack::counted(max_entries, count.clone()),
        Conntrack::counted(max_entries, count),
    )
}

impl<A: Address> Conntrack<A> {
    /// A table of its own of at most `max_entries` flows.
    pub fn new(max_entries: usize) -> Self {
        Self::counted(max_entries, Count::Of(Arc::default()))
    }

    const fn counted(max_entries: usize, count: Count) -> Self {
        Self {
            flows: IrqSafeSpinLock::new(Flows::new(count)),
            max_entries,
        }
    }

    fn max(&self) -> usize {
        match self.max_entries {
            0 => sysctl::MAX.load(Ordering::Relaxed) as usize,
            max => max,
        }
    }

    /// Look up an entry by tuple. Honors both original and reply
    /// directions — matches `__nf_conntrack_find()`.
    pub fn lookup(&self, t: &Tuple<A>) -> Option<Arc<IrqSafeSpinLock<ConntrackEntry<A>>>> {
        let flows = self.flows.lock();
        let id = flows.by_tuple.get(t)?;
        flows.by_id.get(id).cloned()
    }

    fn by_id(&self, id: u64) -> Option<Arc<IrqSafeSpinLock<ConntrackEntry<A>>>> {
        self.flows.lock().by_id.get(&id).cloned()
    }

    /// [`Self::lookup`] of a flow that has not expired
    /// (`nf_conntrack_find_get`).
    fn find(&self, t: &Tuple<A>, now_ns: u64) -> Option<Arc<IrqSafeSpinLock<ConntrackEntry<A>>>> {
        let mut flows = self.flows.lock();
        let id = *flows.by_tuple.get(t)?;
        let entry = flows.by_id.get(&id)?.clone();
        let expired = entry.lock().expires_at_ns <= now_ns;
        if expired {
            flows.remove(id);
            return None;
        }
        Some(entry)
    }

    /// Number of tracked flows.
    pub fn len(&self) -> usize {
        self.flows.lock().by_id.len()
    }

    /// True when no flows are currently tracked.
    pub fn is_empty(&self) -> bool {
        self.flows.lock().by_id.is_empty()
    }

    /// Insert a new flow originating from `original`. Returns the new
    /// entry's Arc. If a same-tuple entry already exists, returns the
    /// existing one (no double-insert). `None` when the table is full and
    /// no entry nearby may be given up (`__nf_conntrack_alloc`).
    pub fn insert_new(
        &self,
        original: Tuple<A>,
        now_ns: u64,
    ) -> Option<Arc<IrqSafeSpinLock<ConntrackEntry<A>>>> {
        if let Some(e) = self.find(&original, now_ns) {
            return Some(e);
        }
        let max = self.max();
        let entry = Arc::new(IrqSafeSpinLock::new(ConntrackEntry::new(
            0, original, now_ns,
        )));
        let mut flows = self.flows.lock();
        // Another CPU may have inserted the flow since.
        if let Some(e) = flows
            .by_tuple
            .get(&original)
            .and_then(|id| flows.by_id.get(id))
        {
            return Some(e.clone());
        }
        flows.sweep(now_ns, max);
        let count = flows.count.get();
        if count.fetch_add(1, Ordering::Relaxed) >= max {
            count.fetch_sub(1, Ordering::Relaxed);
            return None;
        }
        let id = flows.next_id;
        flows.next_id += 1;
        entry.lock().id = id;
        flows.by_tuple.insert(original, id);
        // A flow the other way that has this reply tuple keeps it.
        flows.by_tuple.entry(original.invert()).or_insert(id);
        flows.by_id.insert(id, entry.clone());
        Some(entry)
    }

    /// [`Self::insert_new`] when there is no room asks `other` for some, the
    /// [`Self::make_room`] of the namespace's other table.
    pub(super) fn insert_with_room(
        &self,
        original: Tuple<A>,
        now_ns: u64,
        other: &dyn Fn(u64) -> bool,
    ) -> Option<Arc<IrqSafeSpinLock<ConntrackEntry<A>>>> {
        let entry = self.insert_new(original, now_ns);
        if entry.is_none() && other(now_ns) {
            return self.insert_new(original, now_ns);
        }
        entry
    }

    /// Give up a few entries that have expired, or one that is not assured, for
    /// a flow of the namespace's other table: `early_drop` looks at the flows
    /// of both. False when there were none.
    pub(super) fn make_room(&self, now_ns: u64) -> bool {
        let max = self.max();
        let mut flows = self.flows.lock();
        let before = flows.by_id.len();
        flows.sweep(now_ns, max);
        flows.by_id.len() < before
    }

    /// Find entry `id` by the reply tuple NAT gave it as well. The reply to
    /// the original tuple stays: it is what a reply looks like once its
    /// destination was restored.
    pub fn add_reply_tuple(&self, id: u64, reply: Tuple<A>) {
        self.flows.lock().by_tuple.insert(reply, id);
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

    /// The live flow of a packet with tuple `t`, either way, for a listing.
    fn snapshot_of(&self, t: &Tuple<A>) -> Option<ConntrackSnapshot<A>> {
        let now = narf_scheduler::narf_time::monotonic_ns();
        let entry = self.find(t, now)?;
        let e = entry.lock();
        Some(snapshot_entry(&e, now))
    }

    /// Forget all flows.
    pub(super) fn clear(&self) {
        let old = {
            let mut flows = self.flows.lock();
            let empty = Flows::new(flows.count.clone());
            core::mem::replace(&mut *flows, empty)
        };
        let gone = old.by_id.len();
        old.count.get().fetch_sub(gone, Ordering::Relaxed);
    }

    /// Reset the table — wipe entries and id counter.
    #[doc(hidden)]
    pub fn __reset_for_test(&self) {
        self.clear();
    }
}

static CT: Conntrack = Conntrack::counted(0, Count::Initial);
static CT6: Conntrack<[u8; 16]> = Conntrack::counted(0, Count::Initial);

pub fn ct() -> &'static Conntrack {
    &CT
}

/// The initial namespace's flows of IPv6 packets.
pub(super) fn ct6() -> &'static Conntrack<[u8; 16]> {
    &CT6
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
    pub state: &'static str,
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
        (e.expires_at_ns > now).then(|| snapshot_entry(&e, now))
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

fn snapshot_entry<A: Address>(e: &ConntrackEntry<A>, now: u64) -> ConntrackSnapshot<A> {
    let l4_num = e.original.proto;
    let l4_name = match super::L4Proto::from_u8(l4_num) {
        super::L4Proto::Tcp => "tcp",
        super::L4Proto::Udp => "udp",
        super::L4Proto::Icmp => "icmp",
        super::L4Proto::Other(ICMPV6) => "icmpv6",
        super::L4Proto::Other(47) => "gre",
        super::L4Proto::Other(132) => "sctp",
        super::L4Proto::Other(_) => "unknown",
    };
    let state_str = match (l4_name, e.state, e.tcp_state) {
        ("tcp", _, Some(TcpCtState::SynSent)) => "SYN_SENT",
        ("tcp", _, Some(TcpCtState::SynRecv)) => "SYN_RECV",
        ("tcp", _, Some(TcpCtState::Established)) => "ESTABLISHED",
        ("tcp", _, Some(TcpCtState::FinWait)) => "FIN_WAIT",
        ("tcp", _, Some(TcpCtState::CloseWait)) => "CLOSE_WAIT",
        ("tcp", _, Some(TcpCtState::LastAck)) => "LAST_ACK",
        ("tcp", _, Some(TcpCtState::TimeWait)) => "TIME_WAIT",
        ("tcp", _, Some(TcpCtState::Close)) => "CLOSE",
        (_, CtState::Established, _) => "ESTABLISHED",
        (_, CtState::New, _) => "NEW",
        (_, CtState::Related, _) => "RELATED",
        (_, CtState::Invalid, _) => "INVALID",
    };
    let timeout = (e.expires_at_ns.saturating_sub(now) / 1_000_000_000) as u32;
    ConntrackSnapshot {
        id: e.id,
        l3proto: A::FAMILY.0,
        l3proto_num: A::FAMILY.1,
        l4proto: l4_name,
        l4proto_num: l4_num,
        timeout,
        state: state_str,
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
        use_count: 1,
    }
}

/// Advance a TCP entry's sub-state based on inbound flags + direction.
/// `is_reply` is true when the packet matches the reply tuple (or
/// equivalently, originated from the responder).
pub fn tcp_advance<A: Address>(
    entry: &Arc<IrqSafeSpinLock<ConntrackEntry<A>>>,
    flags: u8,
    is_reply: bool,
    now_ns: u64,
) {
    let mut e = entry.lock();
    let cur = e.tcp_state.unwrap_or(TcpCtState::SynSent);
    let new = next_tcp_state(cur, flags, is_reply);
    e.tcp_state = Some(new);
    e.seen_reply |= is_reply;
    e.assured |= e.seen_reply
        && new == TcpCtState::Established
        && matches!(cur, TcpCtState::SynRecv | TcpCtState::Established);
    e.state = match new {
        TcpCtState::Established => CtState::Established,
        TcpCtState::SynSent | TcpCtState::SynRecv => CtState::New,
        TcpCtState::FinWait
        | TcpCtState::CloseWait
        | TcpCtState::LastAck
        | TcpCtState::TimeWait
        | TcpCtState::Close => CtState::Established, // still tracked while closing
    };
    e.refresh_expiry(now_ns);
}

/// Tiny TCP state machine. Subset that handles SYN_SENT → ESTABLISHED
/// → FIN-driven teardown. Models the `tcp_conntracks` lookup table in
/// Linux `net/netfilter/nf_conntrack_proto_tcp.c:134`.
fn next_tcp_state(cur: TcpCtState, flags: u8, is_reply: bool) -> TcpCtState {
    let syn = flags & TCP_SYN != 0;
    let ack = flags & TCP_ACK != 0;
    let fin = flags & TCP_FIN != 0;
    let rst = flags & TCP_RST != 0;
    if rst {
        return TcpCtState::Close;
    }
    match cur {
        TcpCtState::SynSent => {
            if is_reply && syn && ack {
                TcpCtState::SynRecv
            } else if syn {
                TcpCtState::SynSent
            } else {
                cur
            }
        }
        TcpCtState::SynRecv => {
            // After SYN+ACK, the originator's ACK promotes to ESTABLISHED.
            if fin && !syn {
                TcpCtState::FinWait
            } else if !is_reply && ack && !syn {
                TcpCtState::Established
            } else {
                cur
            }
        }
        TcpCtState::Established if fin && !syn => TcpCtState::FinWait,
        TcpCtState::FinWait | TcpCtState::CloseWait if fin && !syn => TcpCtState::LastAck,
        TcpCtState::FinWait if ack && !syn => TcpCtState::CloseWait,
        TcpCtState::LastAck if ack && !fin && !syn => TcpCtState::TimeWait,
        TcpCtState::Established
        | TcpCtState::FinWait
        | TcpCtState::CloseWait
        | TcpCtState::LastAck
        | TcpCtState::TimeWait
        | TcpCtState::Close => cur,
    }
}

/// The TCP flags of `packet`, whose protocol is TCP. `None` when its header
/// is cut short.
fn tcp_flags<A: Address>(packet: &[u8]) -> Option<u8> {
    // TCP flags are byte 13 of the TCP header.
    let (_, l4, _) = A::transport(packet)?;
    packet.get(l4 + 13).copied()
}

/// Whether a packet of no known flow may begin one. For TCP that is a SYN,
/// or an ACK of a connection older than the table (`tcp_new` with
/// `nf_conntrack_tcp_loose`); for ICMP a request (`icmp_new`, and
/// `valid_new` of `nf_conntrack_icmpv6_packet`).
fn begins_flow<A>(tuple: &Tuple<A>, flags: Option<u8>) -> bool {
    match L4Proto::from_u8(tuple.proto) {
        L4Proto::Tcp => flags.is_some_and(|flags| {
            if flags & TCP_SYN != 0 {
                flags & (TCP_ACK | TCP_RST) == 0
            } else {
                sysctl::TCP_LOOSE.load(Ordering::Relaxed) != 0
                    && flags & TCP_ACK != 0
                    && flags & (TCP_RST | TCP_FIN) == 0
            }
        }),
        L4Proto::Icmp => matches!(tuple.src_port >> 8, 8 | 13 | 15 | 17),
        L4Proto::Other(ICMPV6) => matches!(tuple.src_port >> 8, 128 | 139),
        L4Proto::Udp | L4Proto::Other(_) => true,
    }
}

/// The tuple of a packet that shows it: a later fragment has no ports to tell
/// its flow by.
fn whole_tuple<A: Address>(packet: &[u8]) -> Option<Tuple<A>> {
    let (_, _, later_fragment) = A::transport(packet)?;
    if later_fragment {
        return None;
    }
    A::tuple(packet)
}

/// `nf_conntrack_in`: find the packet's flow, note the packet in it and tag
/// `ctx.conntrack_id` for downstream hooks. With `create`, a flow's first
/// packet gets its entry, or is dropped when the namespace has too many and
/// `other`, the [`Conntrack::make_room`] of its other table, has none to spare
/// either.
fn track<A: Address>(
    table: &Conntrack<A>,
    other: &dyn Fn(u64) -> bool,
    ctx: &mut PktCtx<'_>,
    create: bool,
) -> Verdict {
    let Some(tuple) = whole_tuple::<A>(ctx.packet()) else {
        return Verdict::Accept;
    };
    let tcp = L4Proto::from_u8(tuple.proto) == L4Proto::Tcp;
    let flags = if tcp {
        tcp_flags::<A>(ctx.packet())
    } else {
        None
    };
    let now = narf_scheduler::narf_time::monotonic_ns();
    let mut found = table.find(&tuple, now);
    // `nf_conntrack_tcp_packet`: a SYN over a closed connection is a new
    // flow that uses its ports again.
    let syn = flags.is_some_and(|f| f & (TCP_SYN | TCP_ACK | TCP_RST) == TCP_SYN);
    let closed = found
        .as_ref()
        .map(|entry| {
            let e = entry.lock();
            (e.id, e.tcp_state)
        })
        .filter(|(_, state)| matches!(state, Some(TcpCtState::TimeWait | TcpCtState::Close)));
    if let (true, Some((id, _))) = (syn, closed) {
        table.flows.lock().remove(id);
        found = None;
    }
    let entry = match found {
        Some(entry) => entry,
        None if !create || !begins_flow(&tuple, flags) => return Verdict::Accept,
        None => {
            let Some(entry) = table.insert_with_room(tuple, now, other) else {
                return Verdict::Drop;
            };
            if tcp && !syn {
                entry.lock().tcp_state = Some(TcpCtState::Established);
            }
            entry
        }
    };

    // Direction: matches original if `tuple == entry.original`.
    let is_reply = {
        let e = entry.lock();
        ctx.conntrack_id = Some(e.id);
        tuple != e.original
    };
    if let Some(flags) = flags {
        tcp_advance(&entry, flags, is_reply, now);
    } else if !tcp {
        let mut e = entry.lock();
        if is_reply {
            e.seen_reply = true;
            e.state = CtState::Established;
        }
        // `nf_conntrack_udp_packet`: a stream, past one exchange.
        e.assured |= tuple.proto == L4Proto::Udp.as_u8()
            && e.seen_reply
            && now > e.created_ns + UDP_STREAM_AFTER_NS;
        e.refresh_expiry(now);
    }
    Verdict::Accept
}

/// The flow an ICMP error reports on: the one of the packet it quotes
/// (`nf_conntrack_inet_error`).
fn quoted_tuple<A: Address>(packet: &[u8], tuple: &Tuple<A>) -> Option<Tuple<A>> {
    let (_, l4, _) = A::transport(packet)?;
    let header = match (tuple.proto, tuple.src_port.to_be_bytes()) {
        (1, [3 | 4 | 5 | 11 | 12, _]) => 8,
        // `nf_conntrack_icmpv6_error`.
        (ICMPV6, [0..=127, _]) => 8,
        (ICMPV6, [137, 0]) if quotes_in_redirect(packet, l4) => 48,
        _ => return None,
    };
    A::tuple(packet.get(l4 + header..)?)
}

/// `nf_conntrack_icmpv6_redirect`: whether an ICMPv6 Redirect, whose header is
/// at `l4`, comes from a router on the link and has the packet it is about as
/// its first option (`ND_OPT_REDIRECT_HDR`).
fn quotes_in_redirect(packet: &[u8], l4: usize) -> bool {
    let from_link = packet.get(7) == Some(&255)
        && matches!(packet.get(8..10), Some([0xfe, second]) if second & 0xc0 == 0x80);
    from_link && matches!(packet.get(l4 + 40..l4 + 42), Some([4, length]) if *length != 0)
}

/// Whether an IPv6 packet is one that has no connection by design
/// (`noct_valid_new` in `nf_conntrack_icmpv6_error`): multicast listener,
/// neighbour and multicast router discovery. `ct state` is `untracked` for it.
pub(super) fn is_untracked_ipv6(packet: &[u8]) -> bool {
    whole_tuple::<[u8; 16]>(packet).is_some_and(|tuple| {
        tuple.proto == ICMPV6 && matches!(tuple.src_port >> 8, 130..=136 | 143 | 151 | 152)
    })
}

/// What `ct state` is for `packet` (`nft_ct_get_eval`): any packet of a flow
/// whose responder answered, and any answer, is established. `flow` is the
/// flow that an earlier hook found the packet to be of, whatever its addresses
/// are by now.
pub(super) fn packet_state<A: Address>(
    table: &Conntrack<A>,
    packet: &[u8],
    flow: Option<u64>,
) -> CtState {
    if let Some(entry) = flow.and_then(|id| table.by_id(id)) {
        // An answer was noted in it.
        return if entry.lock().seen_reply {
            CtState::Established
        } else {
            CtState::New
        };
    }
    let Some(tuple) = whole_tuple::<A>(packet) else {
        return CtState::Invalid;
    };
    let now = narf_scheduler::narf_time::monotonic_ns();
    if let Some(entry) = table.find(&tuple, now) {
        let e = entry.lock();
        return if e.seen_reply || tuple != e.original {
            CtState::Established
        } else {
            CtState::New
        };
    }
    if let Some(quoted) = quoted_tuple(packet, &tuple) {
        // The error goes to the sender of the packet it quotes, the way an
        // answer to that packet goes.
        let known = quoted.src_ip == tuple.dst_ip && table.find(&quoted.invert(), now).is_some();
        return if known {
            CtState::Related
        } else {
            CtState::Invalid
        };
    }
    let flags = if L4Proto::from_u8(tuple.proto) == L4Proto::Tcp {
        tcp_flags::<A>(packet)
    } else {
        None
    };
    if begins_flow(&tuple, flags) {
        CtState::New
    } else {
        CtState::Invalid
    }
}

/// Run `f` on the table of the packet's namespace if anything there needs
/// connection tracking: a rule that reads its state or an address
/// translation (`nf_ct_netns_get`). It gets the [`Conntrack::make_room`] of
/// the namespace's other table too.
fn if_used(
    ctx: &mut PktCtx<'_>,
    f: impl FnOnce(&Conntrack, &dyn Fn(u64) -> bool, &mut PktCtx<'_>) -> Verdict,
) -> Verdict {
    if ctx.net_ns_id == 0 {
        return if super::filter::filter().uses_conntrack(NFPROTO_IPV4)
            || super::nat::nat().has_rules()
        {
            f(&CT, &|now| CT6.make_room(now), ctx)
        } else {
            Verdict::Accept
        };
    }
    match ctx.netfilter() {
        Some(ns) if ns.filter.uses_conntrack(NFPROTO_IPV4) || ns.nat.has_rules() => {
            f(&ns.conntrack, &|now| ns.conntrack6.make_room(now), ctx)
        }
        _ => Verdict::Accept,
    }
}

/// [`if_used`] for IPv6 packets, whose addresses are not translated.
fn if_used6(
    ctx: &mut PktCtx<'_>,
    f: impl FnOnce(&Conntrack<[u8; 16]>, &dyn Fn(u64) -> bool, &mut PktCtx<'_>) -> Verdict,
) -> Verdict {
    if ctx.net_ns_id == 0 {
        return if super::filter::filter().uses_conntrack(NFPROTO_IPV6) {
            f(&CT6, &|now| CT.make_room(now), ctx)
        } else {
            Verdict::Accept
        };
    }
    match ctx.netfilter() {
        Some(ns) if ns.filter.uses_conntrack(NFPROTO_IPV6) => {
            f(&ns.conntrack6, &|now| ns.conntrack.make_room(now), ctx)
        }
        _ => Verdict::Accept,
    }
}

/// Whether anything in namespace `net_ns_id` needs the IPv4 flows tracked.
pub(crate) fn in_use(net_ns_id: u64) -> bool {
    if net_ns_id == 0 {
        return super::filter::filter().uses_conntrack(NFPROTO_IPV4)
            || super::nat::nat().has_rules();
    }
    super::namespace::lookup(net_ns_id)
        .is_some_and(|ns| ns.filter.uses_conntrack(NFPROTO_IPV4) || ns.nat.has_rules())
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
    let ipv6 = ctx.l3_proto == L3Proto::Ipv6;
    if ctx.net_ns_id == 0 {
        return if ipv6 {
            track(&CT6, &|now| CT.make_room(now), ctx, true)
        } else {
            track(&CT, &|now| CT6.make_room(now), ctx, true)
        };
    }
    let ns = super::namespace::get(ctx.net_ns_id);
    if ipv6 {
        track(
            &ns.conntrack6,
            &|now| ns.conntrack.make_room(now),
            ctx,
            true,
        )
    } else {
        track(
            &ns.conntrack,
            &|now| ns.conntrack6.make_room(now),
            ctx,
            true,
        )
    }
}

/// PRE_ROUTING and LOCAL_OUT: note the packet in the flow it belongs to.
fn conntrack_in(ctx: &mut PktCtx<'_>) -> Verdict {
    match ctx.l3_proto {
        L3Proto::Ipv4 => if_used(ctx, |table, other, ctx| track(table, other, ctx, false)),
        L3Proto::Ipv6 => if_used6(ctx, |table, other, ctx| track(table, other, ctx, false)),
    }
}

/// LOCAL_IN and POST_ROUTING, after every filter (`nf_conntrack_confirm`): a
/// flow whose first packet got this far has its entry from now on. A packet
/// that was dropped leaves none.
fn conntrack_confirm(ctx: &mut PktCtx<'_>) -> Verdict {
    // Address translation made, or found, the entry before it changed the
    // packet.
    if ctx.conntrack_id.is_some() {
        return Verdict::Accept;
    }
    match ctx.l3_proto {
        L3Proto::Ipv4 => if_used(ctx, confirm),
        L3Proto::Ipv6 => if_used6(ctx, confirm),
    }
}

fn confirm<A: Address>(
    table: &Conntrack<A>,
    other: &dyn Fn(u64) -> bool,
    ctx: &mut PktCtx<'_>,
) -> Verdict {
    let known = A::tuple(ctx.packet()).is_some_and(|tuple| {
        let now = narf_scheduler::narf_time::monotonic_ns();
        table.find(&tuple, now).is_some()
    });
    if known {
        return Verdict::Accept;
    }
    track(table, other, ctx, true)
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
