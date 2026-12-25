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
use core::sync::atomic::Ordering;

use narf_lib::sync::IrqSafeSpinLock;
use narf_lib::sysctl::conntrack::{self as sysctl, timeout_ns, Tunables};

use super::{parse_tuple_ipv4, HookPoint, L4Proto, PktCtx, Tuple, Verdict};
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
pub struct ConntrackEntry {
    pub id: u64,
    /// Tuple in the original direction (the SYN sender's view).
    pub original: Tuple,
    /// Tuple in the reply direction. After NAT this differs from
    /// `original.invert()`.
    pub reply: Tuple,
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

impl ConntrackEntry {
    fn new(id: u64, original: Tuple, sysctl: &Tunables, now_ns: u64) -> Self {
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
        entry.refresh_expiry(sysctl, now_ns);
        entry
    }

    /// Rewrite `reply` after NAT has decided what the masqueraded
    /// reply tuple looks like.
    pub fn set_nat_reply(&mut self, reply: Tuple) {
        self.reply = reply;
    }

    fn refresh_expiry(&mut self, sysctl: &Tunables, now_ns: u64) {
        self.last_seen_ns = now_ns;
        let timeout = match (L4Proto::from_u8(self.original.proto), self.tcp_state) {
            (L4Proto::Tcp, Some(state)) => match state {
                TcpCtState::SynSent => &sysctl.tcp_syn_sent,
                TcpCtState::SynRecv => &sysctl.tcp_syn_recv,
                TcpCtState::Established => &sysctl.tcp_established,
                TcpCtState::FinWait => &sysctl.tcp_fin_wait,
                TcpCtState::CloseWait => &sysctl.tcp_close_wait,
                TcpCtState::LastAck => &sysctl.tcp_last_ack,
                TcpCtState::TimeWait => &sysctl.tcp_time_wait,
                TcpCtState::Close => &sysctl.tcp_close,
            },
            (L4Proto::Tcp, None) => &sysctl.tcp_established,
            (L4Proto::Udp, _) if self.assured => &sysctl.udp_stream,
            (L4Proto::Udp, _) => &sysctl.udp,
            (L4Proto::Icmp, _) => &sysctl.icmp,
            (L4Proto::Other(_), _) => &sysctl.generic,
        };
        let mut idle = timeout_ns(timeout);
        // A connection picked up in the middle.
        if self.tcp_state == Some(TcpCtState::Established) && !self.seen_reply {
            idle = idle.min(timeout_ns(&sysctl.tcp_unacknowledged));
        }
        self.expires_at_ns = now_ns + idle;
    }
}

/// The flows of a table, under its one lock (then an entry's).
#[derive(Debug)]
struct Flows {
    /// Tuple → Entry id. Both `original` and `reply` tuples are keyed
    /// to the same id so a lookup from either side finds the flow.
    by_tuple: BTreeMap<Tuple, u64>,
    /// Entry storage, oldest flow first.
    by_id: BTreeMap<u64, Arc<IrqSafeSpinLock<ConntrackEntry>>>,
    next_id: u64,
    /// Where the next [`Self::sweep`] begins.
    cursor: u64,
}

impl Flows {
    const fn new() -> Self {
        Self {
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
    /// table holds `max`, one more that is not assured: the one idle for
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
    /// Hard cap on simultaneous entries; 0 is `nf_conntrack_max`.
    max_entries: usize,
    /// The timeouts and switches of the table's network namespace.
    sysctl: sysctl::Namespace,
}

impl Conntrack {
    pub const fn new(max_entries: usize) -> Self {
        Self {
            flows: IrqSafeSpinLock::new(Flows::new()),
            max_entries,
            sysctl: sysctl::Namespace::Initial,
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
    pub fn lookup(&self, t: &Tuple) -> Option<Arc<IrqSafeSpinLock<ConntrackEntry>>> {
        let flows = self.flows.lock();
        let id = flows.by_tuple.get(t)?;
        flows.by_id.get(id).cloned()
    }

    fn by_id(&self, id: u64) -> Option<Arc<IrqSafeSpinLock<ConntrackEntry>>> {
        self.flows.lock().by_id.get(&id).cloned()
    }

    /// [`Self::lookup`] of a flow that has not expired
    /// (`nf_conntrack_find_get`).
    fn find(&self, t: &Tuple, now_ns: u64) -> Option<Arc<IrqSafeSpinLock<ConntrackEntry>>> {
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
        original: Tuple,
        now_ns: u64,
    ) -> Option<Arc<IrqSafeSpinLock<ConntrackEntry>>> {
        if let Some(e) = self.find(&original, now_ns) {
            return Some(e);
        }
        let max = match self.max_entries {
            0 => sysctl::MAX.load(Ordering::Relaxed) as usize,
            max => max,
        };
        let entry = Arc::new(IrqSafeSpinLock::new(ConntrackEntry::new(
            0,
            original,
            &self.sysctl,
            now_ns,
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
        if flows.by_id.len() >= max {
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

    /// Find entry `id` by the reply tuple NAT gave it as well. The reply to
    /// the original tuple stays: it is what a reply looks like once its
    /// destination was restored.
    pub fn add_reply_tuple(&self, id: u64, reply: Tuple) {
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

    /// Reset the table — wipe entries and id counter.
    #[doc(hidden)]
    pub fn __reset_for_test(&self) {
        *self.flows.lock() = Flows::new();
    }
}

static CT: Conntrack = Conntrack::sized_by_ram();

pub fn ct() -> &'static Conntrack {
    &CT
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
    pub state: &'static str,
    pub orig_src: [u8; 4],
    pub orig_dst: [u8; 4],
    pub orig_sport: u16,
    pub orig_dport: u16,
    pub reply_src: [u8; 4],
    pub reply_dst: [u8; 4],
    pub reply_sport: u16,
    pub reply_dport: u16,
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
            if e.expires_at_ns > now {
                out.push(snapshot_entry(&e, now));
            }
        }
    }
}

fn snapshot_entry(e: &ConntrackEntry, now: u64) -> ConntrackSnapshot {
    let l4_num = e.original.proto;
    let l4_name = match super::L4Proto::from_u8(l4_num) {
        super::L4Proto::Tcp => "tcp",
        super::L4Proto::Udp => "udp",
        super::L4Proto::Icmp => "icmp",
        super::L4Proto::Other(_) => "other",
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
        l3proto: "ipv4",
        l3proto_num: 2,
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
        assured: e.assured,
        use_count: 1,
    }
}

/// Advance a TCP entry's sub-state based on inbound flags + direction.
/// `is_reply` is true when the packet matches the reply tuple (or
/// equivalently, originated from the responder).
pub fn tcp_advance(
    entry: &Arc<IrqSafeSpinLock<ConntrackEntry>>,
    flags: u8,
    is_reply: bool,
    sysctl: &Tunables,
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
    e.refresh_expiry(sysctl, now_ns);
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
fn tcp_flags(packet: &[u8]) -> Option<u8> {
    // TCP flags are byte 13 of the TCP header, which starts after IHL words.
    let l4 = super::ipv4_l4_offset(packet)?;
    packet.get(l4 + 13).copied()
}

/// Whether a packet of no known flow may begin one. For TCP that is a SYN,
/// or an ACK of a connection older than the table (`tcp_new` with
/// `nf_conntrack_tcp_loose`); for ICMP a request (`icmp_new`).
fn begins_flow(tuple: &Tuple, flags: Option<u8>, sysctl: &Tunables) -> bool {
    match L4Proto::from_u8(tuple.proto) {
        L4Proto::Tcp => flags.is_some_and(|flags| {
            if flags & TCP_SYN != 0 {
                flags & (TCP_ACK | TCP_RST) == 0
            } else {
                sysctl.tcp_loose.load(Ordering::Relaxed) != 0
                    && flags & TCP_ACK != 0
                    && flags & (TCP_RST | TCP_FIN) == 0
            }
        }),
        L4Proto::Icmp => matches!(tuple.src_port >> 8, 8 | 13 | 15 | 17),
        L4Proto::Udp | L4Proto::Other(_) => true,
    }
}

/// `nf_conntrack_in`: find the packet's flow, note the packet in it and tag
/// `ctx.conntrack_id` for downstream hooks. With `create`, a flow's first
/// packet gets its entry, or is dropped when the table is full.
fn track(table: &Conntrack, ctx: &mut PktCtx<'_>, create: bool) -> Verdict {
    // A later fragment has no ports to tell its flow by.
    if super::ipv4_is_later_fragment(ctx.packet()) {
        return Verdict::Accept;
    }
    let Some(tuple) = parse_tuple_ipv4(ctx.packet()) else {
        return Verdict::Accept;
    };
    let tcp = L4Proto::from_u8(tuple.proto) == L4Proto::Tcp;
    let flags = if tcp { tcp_flags(ctx.packet()) } else { None };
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
        None if !create || !begins_flow(&tuple, flags, &table.sysctl) => {
            return Verdict::Accept;
        }
        None => {
            let Some(entry) = table.insert_new(tuple, now) else {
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
        tcp_advance(&entry, flags, is_reply, &table.sysctl, now);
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
        e.refresh_expiry(&table.sysctl, now);
    }
    Verdict::Accept
}

/// The flow an ICMP error reports on: the one of the packet it quotes
/// (`nf_conntrack_inet_error`).
fn quoted_tuple(packet: &[u8], tuple: &Tuple) -> Option<Tuple> {
    if tuple.proto != L4Proto::Icmp.as_u8() || !matches!(tuple.src_port >> 8, 3 | 4 | 5 | 11 | 12) {
        return None;
    }
    let l4 = super::ipv4_l4_offset(packet)?;
    parse_tuple_ipv4(packet.get(l4 + 8..)?)
}

/// What `ct state` is for `packet` (`nft_ct_get_eval`): any packet of a flow
/// whose responder answered, and any answer, is established. `flow` is the
/// flow an earlier hook found the packet to be of, whatever its addresses are
/// by now.
pub(super) fn packet_state(table: &Conntrack, packet: &[u8], flow: Option<u64>) -> CtState {
    if let Some(entry) = flow.and_then(|id| table.by_id(id)) {
        return if entry.lock().seen_reply {
            CtState::Established
        } else {
            CtState::New
        };
    }
    if super::ipv4_is_later_fragment(packet) {
        return CtState::Invalid;
    }
    let Some(tuple) = parse_tuple_ipv4(packet) else {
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
        tcp_flags(packet)
    } else {
        None
    };
    if begins_flow(&tuple, flags, &table.sysctl) {
        CtState::New
    } else {
        CtState::Invalid
    }
}

/// Run `f` on the table of namespace `net_ns_id` if anything there needs
/// connection tracking: a rule that reads its state or an address
/// translation (`nf_ct_netns_get`).
fn if_used(net_ns_id: u64, f: impl FnOnce(&Conntrack) -> Verdict) -> Verdict {
    if net_ns_id == 0 {
        return if super::filter::filter().uses_conntrack() || super::nat::nat().has_rules() {
            f(&CT)
        } else {
            Verdict::Accept
        };
    }
    match super::namespace::lookup(net_ns_id) {
        Some(ns) if ns.filter.uses_conntrack() || ns.nat.has_rules() => f(&ns.conntrack),
        _ => Verdict::Accept,
    }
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
    if ctx.net_ns_id == 0 {
        return track(&CT, ctx, true);
    }
    let namespace = super::namespace::get(ctx.net_ns_id);
    track(&namespace.conntrack, ctx, true)
}

/// PRE_ROUTING and LOCAL_OUT: note the packet in the flow it belongs to.
fn conntrack_in(ctx: &mut PktCtx<'_>) -> Verdict {
    if_used(ctx.net_ns_id, |table| track(table, ctx, false))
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
    if_used(ctx.net_ns_id, |table| {
        let known = parse_tuple_ipv4(ctx.packet()).is_some_and(|tuple| {
            let now = narf_scheduler::narf_time::monotonic_ns();
            table.find(&tuple, now).is_some()
        });
        if known {
            return Verdict::Accept;
        }
        track(table, ctx, true)
    })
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
