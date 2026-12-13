// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Related Linux source: net/mac80211/tx.c, include/net/{fq_impl,codel_impl}.h.
// See LICENSES.md.

//! Host-managed wireless transmit scheduling with WMM, flow DRR and CoDel.
//!
//! Modified 2026-12-13: extracted from NARF (https://github.com/hodgesds/narf,
//! 155a11313), drivers/wireless/ath11k/src/ath11k/txq.rs. NARF's ath11k
//! implementation follows Linux mac80211's ieee80211_next_txq, fq_tin_enqueue,
//! fq_tin_dequeue and codel_dequeue.

use alloc::{collections::VecDeque, vec::Vec};

use narf_net_queue::QueueReadiness;

use crate::AccessCategory::{self, Background, BestEffort, Video, Voice};

const SERVICE_ORDER: [AccessCategory; NUM_ACS] = [Voice, Video, BestEffort, Background];

const fn access_category(tid: u8) -> AccessCategory {
    const UP_TO_AC: [AccessCategory; 8] = [
        BestEffort, Background, Background, BestEffort, Video, Video, Voice, Voice,
    ];
    UP_TO_AC[(tid & 7) as usize]
}

/// An owned driver packet and its congestion handling.
pub trait TxPacket {
    /// Stable hash for packets in the same flow.
    fn flow_hash(&self) -> u32;
    /// Packet bytes used for deficit and queue length accounting.
    fn packet_len(&self) -> usize;
    /// Bytes retained outside the packet value, including spare allocation capacity.
    fn retained_bytes(&self) -> usize;
    /// Mark the packet for congestion if its protocol supports marking.
    /// A false result leaves CoDel to drop the packet.
    fn mark_congestion(&mut self) -> bool {
        false
    }
}

/// `IEEE80211_NUM_ACS`.
pub const NUM_ACS: usize = 4;
/// `IEEE80211_NUM_TIDS`.
pub const NUM_TIDS: usize = 16;
/// `ieee80211_txq_setup_flows`: `fq_init(fq, 4096)`.
pub const FQ_FLOW_COUNT: usize = 4096;
/// `fq_init`: `fq->quantum`.
pub const FQ_QUANTUM: i32 = 300;
/// `fq_init`: `fq->limit`.
pub const FQ_LIMIT: usize = 8192;
/// `ieee80211_txq_setup_flows`: `fq->memory_limit` for VHT-capable devices.
pub const FQ_MEMORY_LIMIT: usize = 16 << 20;
/// mac80211's `cparams.target` in `ieee80211_txq_setup_flows`.
pub const CODEL_TARGET_MS: u64 = 20;
/// mac80211's `cparams.interval` in `ieee80211_txq_setup_flows`.
pub const CODEL_INTERVAL_MS: u64 = 100;
/// The `codel_should_drop` low-backlog guard (`params->mtu`).
pub const CODEL_MTU: usize = 1500;

/// Counters corresponding to the fq / CoDel state mac80211 maintains for
/// TXQs. `codel_dropped` frames are retrievable through
/// [`TxQueues::take_dropped`] for completion by the driver.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct TxqStats {
    pub enqueued: u32,
    /// `fq->overlimit`.
    pub overlimit: u32,
    /// `codel_stats.drop_count`.
    pub codel_dropped: u32,
    /// `codel_stats.ecn_mark` (`cparams.ecn = true`).
    pub codel_ecn_marked: u32,
    /// Hash buckets occupied by a different TID and therefore routed to
    /// that TID's `default_flow` (`fq->collisions`).
    pub collisions: u32,
    /// Purged (`ieee80211_purge_sta_txqs`, interface down).
    pub purged: u32,
}

#[derive(Debug)]
struct Entry<F> {
    frame: F,
    enqueue_ms: u64,
    /// NARF's `skb->truesize` counterpart: owned Ethernet allocation plus
    /// the queue entry. This bounds retained memory even when a producer
    /// supplied a vector with spare capacity.
    memory_bytes: usize,
}

impl<F: TxPacket> Entry<F> {
    fn new(frame: F, enqueue_ms: u64) -> Self {
        let memory_bytes = frame
            .retained_bytes()
            .max(frame.packet_len())
            .saturating_add(core::mem::size_of::<Self>());
        Entry {
            frame,
            enqueue_ms,
            memory_bytes,
        }
    }

    fn len(&self) -> usize {
        self.frame.packet_len()
    }
}

#[derive(Clone, Copy, Debug, Default)]
struct Codel {
    first_above_ms: Option<u64>,
    dropping: bool,
    drop_next_ms: u64,
    count: u32,
    lastcount: u32,
}

#[derive(Debug)]
struct Flow<F> {
    queue: VecDeque<Entry<F>>,
    backlog_bytes: usize,
    deficit: i32,
    codel: Codel,
}

impl<F: TxPacket> Flow<F> {
    fn new() -> Self {
        Self {
            queue: VecDeque::new(),
            backlog_bytes: 0,
            deficit: 0,
            codel: Codel::default(),
        }
    }

    fn push(&mut self, entry: Entry<F>) {
        self.backlog_bytes = self.backlog_bytes.saturating_add(entry.len());
        self.queue.push_back(entry);
    }

    fn pop(&mut self) -> Option<Entry<F>> {
        let entry = self.queue.pop_front()?;
        self.backlog_bytes = self.backlog_bytes.saturating_sub(entry.len());
        if self.queue.is_empty() {
            self.codel.dropping = false;
            self.codel.first_above_ms = None;
        }
        Some(entry)
    }
}

#[derive(Debug)]
struct GlobalFlow<F> {
    /// The one TID that may occupy this shared fq bucket. Linux routes a
    /// collision with a different `fq_tin` to that tin's fallback flow.
    owner: Option<u8>,
    flow: Flow<F>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum FlowId {
    Global(usize),
    Default,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum FlowChain {
    New,
    Old,
}

#[derive(Debug)]
struct Tin<F> {
    /// `fq_tin::new_flows` and `old_flows`; both contain a flow at most once.
    new_flows: VecDeque<FlowId>,
    old_flows: VecDeque<FlowId>,
    default_flow: Flow<F>,
    /// `fq_tin::backlog_packets`; also makes the active-TXQ probe O(1).
    backlog_packets: usize,
}

/// One interface's software TXQs (one `fq_tin` per TID), a shared `fq` flow table, and
/// per-category scheduling cursors.
#[derive(Debug)]
pub struct TxQueues<F> {
    tins: [Tin<F>; NUM_TIDS],
    flows: Vec<GlobalFlow<F>>,
    /// The equivalent of mac80211's active-TXQ scheduler cursor for each AC.
    next_tid: [u8; NUM_ACS],
    limit: usize,
    memory_limit: usize,
    backlog_packets: usize,
    backlog_memory: usize,
    /// CoDel drops that still need requested-status handling in the runtime.
    dropped: VecDeque<F>,
    pub stats: TxqStats,
}

impl<F: TxPacket> Default for TxQueues<F> {
    fn default() -> Self {
        Self::with_limits(FQ_LIMIT, FQ_MEMORY_LIMIT)
    }
}

impl<F: TxPacket> TxQueues<F> {
    /// Create queues with caller-supplied packet and retained-byte limits.
    pub fn with_limits(limit: usize, memory_limit: usize) -> Self {
        let mut flows = Vec::with_capacity(FQ_FLOW_COUNT);
        for _ in 0..FQ_FLOW_COUNT {
            flows.push(GlobalFlow {
                owner: None,
                flow: Flow::new(),
            });
        }
        TxQueues {
            tins: core::array::from_fn(|_| Tin {
                new_flows: VecDeque::new(),
                old_flows: VecDeque::new(),
                default_flow: Flow::new(),
                backlog_packets: 0,
            }),
            flows,
            next_tid: [0; NUM_ACS],
            limit,
            memory_limit,
            backlog_packets: 0,
            backlog_memory: 0,
            dropped: VecDeque::new(),
            stats: TxqStats::default(),
        }
    }

    /// Frames waiting in AC `ac`, across every one of its TID TXQs.
    pub fn len(&self, ac: AccessCategory) -> usize {
        (0..NUM_TIDS)
            .filter(|&tid| access_category(tid as u8) == ac)
            .map(|tid| self.len_tid(tid as u8))
            .sum()
    }

    /// Frames waiting in one `ieee80211_txq`.
    pub fn len_tid(&self, tid: u8) -> usize {
        let tid = usize::from(tid & 0x0f);
        self.tins[tid].backlog_packets
    }

    /// Frames waiting in every TXQ (`fq->backlog`).
    pub fn backlog(&self) -> usize {
        self.backlog_packets
    }

    pub fn is_empty(&self) -> bool {
        self.backlog_packets == 0
    }

    fn flow(&self, tid: u8, id: FlowId) -> &Flow<F> {
        match id {
            FlowId::Global(i) => &self.flows[i].flow,
            FlowId::Default => &self.tins[usize::from(tid)].default_flow,
        }
    }

    fn flow_mut(&mut self, tid: u8, id: FlowId) -> &mut Flow<F> {
        match id {
            FlowId::Global(i) => &mut self.flows[i].flow,
            FlowId::Default => &mut self.tins[usize::from(tid)].default_flow,
        }
    }

    /// Remove an empty flow from the active lists. The lists are short (at
    /// most the number of nonempty flows in one TID), so this avoids an
    /// intrusive-list allocation while retaining mac80211's no-duplicate
    /// invariant.
    fn unlink_active(&mut self, tid: u8, id: FlowId) {
        let tin = &mut self.tins[usize::from(tid)];
        for chain in [&mut tin.new_flows, &mut tin.old_flows] {
            let n = chain.len();
            for _ in 0..n {
                let current = chain.pop_front().expect("known queue length");
                if current != id {
                    chain.push_back(current);
                }
            }
        }
    }

    fn clear_owner_if_empty(&mut self, tid: u8, id: FlowId) {
        if let FlowId::Global(i) = id {
            if self.flows[i].flow.queue.is_empty() {
                debug_assert_eq!(self.flows[i].owner, Some(tid));
                self.flows[i].owner = None;
            }
        }
    }

    /// Dequeue one entry from a concrete flow and update the global fq
    /// accounting (`__fq_adjust_removal`).
    fn pop_flow(&mut self, tid: u8, id: FlowId) -> Option<Entry<F>> {
        let entry = self.flow_mut(tid, id).pop()?;
        self.backlog_packets = self.backlog_packets.saturating_sub(1);
        self.backlog_memory = self.backlog_memory.saturating_sub(entry.memory_bytes);
        let tin = &mut self.tins[usize::from(tid)];
        tin.backlog_packets = tin.backlog_packets.saturating_sub(1);
        if self.flow(tid, id).queue.is_empty() {
            self.clear_owner_if_empty(tid, id);
            self.unlink_active(tid, id);
        }
        Some(entry)
    }

    /// Linux's `reciprocal_scale(hash, 4096)`: the high 12 bits select a
    /// bucket. A nonzero hash avoids putting unknown traffic in bucket zero.
    fn flow_bucket(hash: u32) -> usize {
        ((u64::from(hash) * FQ_FLOW_COUNT as u64) >> 32) as usize
    }

    /// `fq_tin_enqueue` into the selected TID. `now_ms` is the runtime's
    /// monotonic clock, captured when a netdev frame crosses into the TXQ.
    /// Over `fq->limit` / `memory_limit`, `fq_flow_drop` drops up to half
    /// (at most 32) of the fattest flow's head and returns those frames.
    pub fn enqueue(&mut self, tid: u8, now_ms: u64, frame: F) -> Vec<F> {
        let tid = tid & 0x0f;
        let index = Self::flow_bucket(frame.flow_hash());
        let id = match self.flows[index].owner {
            Some(owner) if owner != tid => {
                self.stats.collisions = self.stats.collisions.saturating_add(1);
                FlowId::Default
            }
            _ => FlowId::Global(index),
        };
        if let FlowId::Global(i) = id {
            self.flows[i].owner = Some(tid);
        }
        let entry = Entry::new(frame, now_ms);
        let was_empty = self.flow(tid, id).queue.is_empty();
        self.backlog_packets = self.backlog_packets.saturating_add(1);
        self.backlog_memory = self.backlog_memory.saturating_add(entry.memory_bytes);
        let tin = &mut self.tins[usize::from(tid)];
        tin.backlog_packets = tin.backlog_packets.saturating_add(1);
        self.flow_mut(tid, id).push(entry);
        if was_empty {
            self.flow_mut(tid, id).deficit = FQ_QUANTUM;
            self.tins[usize::from(tid)].new_flows.push_back(id);
        }
        self.stats.enqueued = self.stats.enqueued.saturating_add(1);

        let mut dropped = Vec::new();
        while self.backlog_packets > self.limit || self.backlog_memory > self.memory_limit {
            let Some((drop_tid, drop_id)) = self.fattest_flow() else {
                break;
            };
            // `fq_flow_drop`: `min(32, qlen / 2)`, with its do/while
            // guaranteeing one dropped packet for a one-packet flow.
            let n = (self.flow(drop_tid, drop_id).queue.len() / 2).clamp(1, 32);
            let mut made_progress = false;
            for _ in 0..n {
                let Some(entry) = self.pop_flow(drop_tid, drop_id) else {
                    break;
                };
                dropped.push(entry.frame);
                made_progress = true;
            }
            if !made_progress {
                break;
            }
            self.stats.overlimit = self.stats.overlimit.saturating_add(1);
        }
        dropped
    }

    fn fattest_flow(&self) -> Option<(u8, FlowId)> {
        let mut best: Option<(u8, FlowId, usize)> = None;
        for (i, global) in self.flows.iter().enumerate() {
            let Some(tid) = global.owner else { continue };
            let bytes = global.flow.backlog_bytes;
            if match best {
                None => true,
                Some((_, _, current)) => bytes > current,
            } {
                best = Some((tid, FlowId::Global(i), bytes));
            }
        }
        for tid in 0..NUM_TIDS as u8 {
            let flow = &self.tins[usize::from(tid)].default_flow;
            if flow.queue.is_empty() {
                continue;
            }
            let bytes = flow.backlog_bytes;
            if match best {
                None => true,
                Some((_, _, current)) => bytes > current,
            } {
                best = Some((tid, FlowId::Default, bytes));
            }
        }
        best.map(|(tid, id, _)| (tid, id))
    }

    fn has_pending_tid(&self, tid: u8) -> bool {
        self.len_tid(tid) != 0
    }

    /// Select a runnable TID in VO, VI, BE, BK order. TIDs in one category
    /// take turns, and each TID uses flow DRR and CoDel. Readiness is checked
    /// before removing or marking a packet from its TID.
    pub fn dequeue(
        &mut self,
        now_ms: u64,
        ready: &(impl QueueReadiness<u8> + ?Sized),
    ) -> Option<(u8, F)> {
        for ac in SERVICE_ORDER {
            let ac_index = ac as usize;
            let start = self.next_tid[ac_index];
            for step in 0..NUM_TIDS as u8 {
                let tid = start.wrapping_add(step) & 0x0f;
                if access_category(tid) != ac
                    || !self.has_pending_tid(tid)
                    || !ready.can_dequeue(tid)
                {
                    continue;
                }
                if let Some(frame) = self.dequeue_tin(tid, now_ms) {
                    self.next_tid[ac_index] = tid.wrapping_add(1) & 0x0f;
                    return Some((tid, frame));
                }
            }
        }
        None
    }

    fn dequeue_tin(&mut self, tid: u8, now_ms: u64) -> Option<F> {
        loop {
            let (id, chain) = {
                let tin = &mut self.tins[usize::from(tid)];
                if let Some(id) = tin.new_flows.pop_front() {
                    (id, FlowChain::New)
                } else {
                    (tin.old_flows.pop_front()?, FlowChain::Old)
                }
            };
            if self.flow(tid, id).queue.is_empty() {
                self.clear_owner_if_empty(tid, id);
                continue;
            }
            let deficit = self.flow(tid, id).deficit;
            if deficit <= 0 {
                self.flow_mut(tid, id).deficit = deficit.saturating_add(FQ_QUANTUM);
                self.tins[usize::from(tid)].old_flows.push_back(id);
                continue;
            }

            match self.codel_action(tid, id, now_ms) {
                CodelAction::Send { ecn_marked } => {
                    let entry = self.pop_flow(tid, id)?;
                    let len = i32::try_from(entry.len()).unwrap_or(i32::MAX);
                    let after = self.flow(tid, id).deficit.saturating_sub(len);
                    self.flow_mut(tid, id).deficit = after;
                    if !self.flow(tid, id).queue.is_empty() {
                        self.requeue_front(tid, chain, id);
                    }
                    if ecn_marked {
                        self.stats.codel_ecn_marked = self.stats.codel_ecn_marked.saturating_add(1);
                    }
                    return Some(entry.frame);
                }
                CodelAction::Drop => {
                    let entry = self.pop_flow(tid, id)?;
                    self.dropped.push_back(entry.frame);
                    self.stats.codel_dropped = self.stats.codel_dropped.saturating_add(1);
                    // CoDel immediately evaluates the next packet while its
                    // control law is due, without charging DRR service.
                    if !self.flow(tid, id).queue.is_empty() {
                        self.requeue_front(tid, chain, id);
                    }
                }
            }
        }
    }

    fn requeue_front(&mut self, tid: u8, chain: FlowChain, id: FlowId) {
        match chain {
            FlowChain::New => self.tins[usize::from(tid)].new_flows.push_front(id),
            FlowChain::Old => self.tins[usize::from(tid)].old_flows.push_front(id),
        }
    }

    /// Take ownership of CoDel drops for driver completion. Call after each
    /// dequeue pass, including when no packet was selected.
    pub fn take_dropped(&mut self) -> Vec<F> {
        self.dropped.drain(..).collect()
    }

    fn first_pending_flow(&self) -> Option<(u8, FlowId)> {
        for tid in 0..NUM_TIDS as u8 {
            if !self.tins[usize::from(tid)].default_flow.queue.is_empty() {
                return Some((tid, FlowId::Default));
            }
            if let Some((i, _)) = self
                .flows
                .iter()
                .enumerate()
                .find(|(_, flow)| flow.owner == Some(tid) && !flow.flow.queue.is_empty())
            {
                return Some((tid, FlowId::Global(i)));
            }
        }
        None
    }

    /// Take any queued frame (for a purge that reports each one). Queue-stop
    /// and CoDel do not apply to an explicit purge.
    pub fn take_any(&mut self) -> Option<F> {
        let (tid, id) = self.first_pending_flow()?;
        let entry = self.pop_flow(tid, id)?;
        self.stats.purged = self.stats.purged.saturating_add(1);
        Some(entry.frame)
    }

    /// `ieee80211_purge_sta_txqs`: drop every queued frame; returns how many.
    /// Frames already placed in [`Self::take_dropped`] are terminal CoDel
    /// drops, not newly purged frames.
    pub fn purge(&mut self) -> u32 {
        let mut n = 0u32;
        while self.take_any().is_some() {
            n = n.saturating_add(1);
        }
        for tin in &mut self.tins {
            tin.new_flows.clear();
            tin.old_flows.clear();
        }
        n
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum CodelAction {
    Send { ecn_marked: bool },
    Drop,
}

impl<F: TxPacket> TxQueues<F> {
    /// Port of the decisions in Linux's `codel_dequeue`. NARF keeps queue
    /// timestamps in milliseconds; mac80211 sets 20 ms target, 100 ms
    /// interval, and ECN enabled for TXQs.
    fn codel_action(&mut self, tid: u8, id: FlowId, now_ms: u64) -> CodelAction {
        let flow = self.flow_mut(tid, id);
        let delay = match flow.queue.front() {
            Some(head) => now_ms.saturating_sub(head.enqueue_ms),
            None => {
                flow.codel.dropping = false;
                return CodelAction::Drop;
            }
        };
        let should_drop = if delay < CODEL_TARGET_MS || flow.backlog_bytes <= CODEL_MTU {
            flow.codel.first_above_ms = None;
            false
        } else {
            match flow.codel.first_above_ms {
                None => {
                    flow.codel.first_above_ms = Some(now_ms.saturating_add(CODEL_INTERVAL_MS));
                    false
                }
                // `codel_time_after`, rather than `after_eq`: the queue
                // must remain above target for the whole interval.
                Some(at) => now_ms > at,
            }
        };

        if flow.codel.dropping {
            if !should_drop {
                flow.codel.dropping = false;
                return CodelAction::Send { ecn_marked: false };
            }
            if now_ms < flow.codel.drop_next_ms {
                return CodelAction::Send { ecn_marked: false };
            }
            flow.codel.count = flow.codel.count.saturating_add(1);
            flow.codel.drop_next_ms =
                codel_control_law(flow.codel.drop_next_ms, CODEL_INTERVAL_MS, flow.codel.count);
            let marked = flow
                .queue
                .front_mut()
                .is_some_and(|entry| entry.frame.mark_congestion());
            return if marked {
                CodelAction::Send { ecn_marked: true }
            } else {
                CodelAction::Drop
            };
        }

        if !should_drop {
            return CodelAction::Send { ecn_marked: false };
        }

        // `codel_dequeue` starts (or quickly restarts) the control law at
        // the first packet above target. Linux's reciprocal-square-root
        // approximation and this exact integer square root choose the same
        // monotonically increasing drop cadence.
        let delta = flow.codel.count.saturating_sub(flow.codel.lastcount);
        if delta <= 1
            || now_ms.saturating_sub(flow.codel.drop_next_ms)
                >= CODEL_INTERVAL_MS.saturating_mul(16)
        {
            flow.codel.count = 1;
        } else {
            flow.codel.count = delta;
        }
        flow.codel.lastcount = flow.codel.count;
        flow.codel.dropping = true;
        flow.codel.drop_next_ms = codel_control_law(now_ms, CODEL_INTERVAL_MS, flow.codel.count);
        let marked = flow
            .queue
            .front_mut()
            .is_some_and(|entry| entry.frame.mark_congestion());
        if marked {
            CodelAction::Send { ecn_marked: true }
        } else {
            CodelAction::Drop
        }
    }
}

fn codel_control_law(at_ms: u64, interval_ms: u64, count: u32) -> u64 {
    at_ms.saturating_add(interval_ms / u64::from(integer_sqrt(count.max(1))))
}

fn integer_sqrt(n: u32) -> u32 {
    let mut op = n;
    let mut res = 0u32;
    let mut one = 1u32 << 30;
    while one > op {
        one >>= 2;
    }
    while one != 0 {
        let trial = res.saturating_add(one);
        if op >= trial {
            op = op.saturating_sub(trial);
            res = res.saturating_add(one << 1);
        }
        res >>= 1;
        one >>= 2;
    }
    res.max(1)
}
