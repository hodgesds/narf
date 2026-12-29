// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Related Linux source: net/sched/sch_fq_codel.c, net/sched/sch_fq.c,
// include/net/codel_impl.h. See LICENSES.md.

//! `fq_codel` ethernet qdisc queueing (Linux `net/sched/sch_fq_codel.c`):
//! stochastic flow classification by flow hash into `flows` queues,
//! deficit round-robin (DRR) service with new-flow priority
//! (`new_flows` before `old_flows`, a flow that was idle rejoins as new),
//! and per-flow CoDel AQM from the merged `narf-net-aqm` crate (#3639,
//! the wifi TXQ's policy) deciding send / ECN-mark / drop at dequeue.
//!
//! This module is the pure queue: the caller (`crate::txq`) owns frame
//! storage accounting, the clock, flow hashing (`skb_get_hash`) and ECN
//! marking of the frame bytes ([`ecn_mark_ce`]). Nothing is allocated
//! until a queue is constructed, which happens when `tc` grafts the
//! qdisc on a transmit queue — never at boot for queues nobody asked
//! to shape.
//!
//! Linux defaults (`fq_codel_init` / tc-fq_codel(8)): limit 10240
//! packets, flows 1024, quantum 1514 bytes, target 5 ms, interval
//! 100 ms, ECN on, memory_limit 32 MiB, drop_batch 64. The CoDel
//! decision runs at the AQM crate's millisecond resolution; `tc`
//! target/interval values are stored in microseconds and rounded up
//! to whole milliseconds for the control law. `ce_threshold` (and its
//! selector/mask) is not implemented and is refused by the `tc`
//! surface rather than accepted and ignored.

use narf_lib::tcb_arena::TcbVec;
use narf_lib::tcb_map::{TcbChunks, TcbQueue};

use narf_net_aqm::{Action, BufferbloatPolicy, CodelParams, CodelState, HeadSample, Policy};

/// `fq_codel` parameters (`struct fq_codel_sched_data` + `codel_params`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FqCodelParams {
    /// CoDel `target`, microseconds as `tc` carries it
    /// (`TCA_FQ_CODEL_TARGET`).
    pub target_us: u32,
    /// CoDel `interval`, microseconds (`TCA_FQ_CODEL_INTERVAL`).
    pub interval_us: u32,
    /// Hard packet limit (`TCA_FQ_CODEL_LIMIT`, `sch->limit`).
    pub limit: u32,
    /// Flow table size (`TCA_FQ_CODEL_FLOWS`); rounded up to a power
    /// of two at construction, as Linux sizes its hash table.
    pub flows: u32,
    /// DRR quantum in bytes (`TCA_FQ_CODEL_QUANTUM`).
    pub quantum: u32,
    /// Mark ECN instead of dropping when the packet allows it
    /// (`TCA_FQ_CODEL_ECN`).
    pub ecn: bool,
    /// Byte limit on the whole queue (`TCA_FQ_CODEL_MEMORY_LIMIT`).
    pub memory_limit: u32,
    /// Most packets one overlimit episode drops
    /// (`TCA_FQ_CODEL_DROP_BATCH_SIZE`).
    pub drop_batch: u32,
}

impl Default for FqCodelParams {
    /// Linux `fq_codel_init` defaults (tc-fq_codel(8)).
    fn default() -> Self {
        Self {
            target_us: 5_000,
            interval_us: 100_000,
            limit: 10_240,
            flows: 1_024,
            quantum: 1_514,
            ecn: true,
            memory_limit: 32 * 1024 * 1024,
            drop_batch: 64,
        }
    }
}

impl FqCodelParams {
    /// NARF bound on the flow table (Linux caps `flows` at load time
    /// because the table is allocated then; 64K flows of queue state
    /// is already far beyond an ethernet TXQ's needs).
    pub const MAX_FLOWS: u32 = 65_536;

    /// Whether `tc` may create/change to these parameters. Zero
    /// quantum/interval would wedge DRR / the control law; Linux
    /// rejects a zero interval in `codel_change` likewise.
    pub fn validate(&self) -> Result<(), ()> {
        if self.quantum == 0 || self.interval_us == 0 || self.flows == 0 {
            return Err(());
        }
        if self.flows > Self::MAX_FLOWS {
            return Err(());
        }
        Ok(())
    }

    fn codel(&self) -> CodelParams {
        CodelParams {
            // Millisecond control law (AQM crate): round up so a
            // sub-millisecond target is never silently zero.
            target_ms: u64::from(self.target_us.div_ceil(1_000)),
            interval_ms: u64::from(self.interval_us.div_ceil(1_000)).max(1),
            // `cparams.mtu` is `psched_mtu(dev)` in Linux, independent
            // of a `tc`-changed quantum; the AQM crate's fq_codel
            // preset carries the ethernet value.
            mtu: CodelParams::FQ_CODEL.mtu,
            ecn: self.ecn,
        }
    }
}

/// Counters (`struct tc_fq_codel_qd_stats` fields this queue keeps,
/// plus total CoDel/overlimit drops for `gnet_stats_queue`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct FqCodelStats {
    pub maxpacket: u32,
    pub drop_overlimit: u32,
    pub drop_overmemory: u32,
    pub ecn_mark: u32,
    pub new_flow_count: u32,
    /// Every packet the qdisc dropped (CoDel + overlimit).
    pub drops: u32,
}

#[derive(Debug)]
struct Queued<T> {
    pkt: T,
    len: u32,
    enqueue_ms: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum List {
    None,
    New,
    Old,
}

#[derive(Debug)]
struct Flow<T> {
    queue: TcbQueue<Queued<T>>,
    backlog: u32,
    deficit: i32,
    codel: CodelState,
    list: List,
}

impl<T> Default for Flow<T> {
    fn default() -> Self {
        Self {
            queue: TcbQueue::new(),
            backlog: 0,
            deficit: 0,
            codel: CodelState::default(),
            list: List::None,
        }
    }
}

/// The flow being served, and which list it came from: a new flow
/// arriving while an old flow is mid-quantum preempts it (Linux
/// `fq_codel_dequeue` always starts at the `new_flows` head).
#[derive(Clone, Copy, Debug)]
struct Current {
    flow: usize,
    from_new: bool,
}

/// One `fq_codel` instance: a transmit queue's worth of flow queues.
#[derive(Debug)]
pub struct FqCodelQueue<T> {
    params: FqCodelParams,
    flows: TcbVec<Flow<T>>,
    new_flows: TcbQueue<usize>,
    old_flows: TcbQueue<usize>,
    current: Option<Current>,
    qlen: u32,
    backlog: u32,
    stats: FqCodelStats,
}

/// What an enqueue did: the packet queued; `dropped` holds packets an
/// overlimit episode shed from the longest flow (possibly including
/// the one just queued, as in Linux), for the caller to free/count.
#[derive(Debug)]
pub struct Enqueued<T> {
    pub dropped: TcbChunks<T>,
}

/// What a dequeue did: the packet to transmit (ECN-marked in place
/// when CoDel said mark and marking succeeded) and the packets CoDel
/// dropped on the way to it.
#[derive(Debug)]
pub struct Dequeued<T> {
    pub pkt: Option<T>,
    pub dropped: TcbChunks<T>,
}

impl<T> FqCodelQueue<T> {
    pub fn new(mut params: FqCodelParams) -> Self {
        params.flows = params.flows.max(1).next_power_of_two();
        let flows = (0..params.flows).map(|_| Flow::default()).collect();
        Self {
            params,
            flows,
            new_flows: TcbQueue::new(),
            old_flows: TcbQueue::new(),
            current: None,
            qlen: 0,
            backlog: 0,
            stats: FqCodelStats::default(),
        }
    }

    pub fn params(&self) -> FqCodelParams {
        self.params
    }

    /// `fq_codel_change`: every parameter but `flows` (the table is
    /// allocated at init; the `tc` surface refuses a flows change).
    pub fn set_params(&mut self, mut params: FqCodelParams) {
        params.flows = self.params.flows;
        self.params = params;
    }

    pub fn qlen(&self) -> u32 {
        self.qlen
    }
    pub fn backlog(&self) -> u32 {
        self.backlog
    }
    pub fn stats(&self) -> FqCodelStats {
        self.stats
    }
    /// `(new_flows_len, old_flows_len)` for `tc_fq_codel_qd_stats`;
    /// the flow being served counts with the list it came from.
    pub fn flow_list_lens(&self) -> (u32, u32) {
        let (mut new, mut old) = (self.new_flows.len() as u32, self.old_flows.len() as u32);
        if let Some(cur) = self.current {
            if cur.from_new {
                new += 1;
            } else {
                old += 1;
            }
        }
        (new, old)
    }

    /// `fq_codel_classify` + `fq_codel_enqueue`: `hash` is the flow
    /// hash (`skb_get_hash`); the flow is `hash % flows` (Linux
    /// `reciprocal_scale`, equivalent for a power-of-two table). An
    /// idle flow joins `new_flows` with a full quantum. Over the
    /// packet or memory limit, `fq_codel_drop` sheds up to
    /// `drop_batch` head packets from the longest-backlog flow.
    pub fn enqueue(&mut self, hash: u32, len: u32, now_ms: u64, pkt: T) -> Enqueued<T> {
        let idx = (hash as usize) & (self.flows.len() - 1);
        self.stats.maxpacket = self.stats.maxpacket.max(len);
        let flow = &mut self.flows[idx];
        if flow.queue.is_empty()
            && flow.list == List::None
            && self.current.is_none_or(|c| c.flow != idx)
        {
            flow.list = List::New;
            flow.deficit = self.params.quantum as i32;
            self.new_flows.push_back(idx);
            self.stats.new_flow_count = self.stats.new_flow_count.wrapping_add(1);
        }
        flow.backlog = flow.backlog.saturating_add(len);
        flow.queue.push_back(Queued {
            pkt,
            len,
            enqueue_ms: now_ms,
        });
        self.qlen += 1;
        self.backlog = self.backlog.saturating_add(len);

        let mut dropped = TcbChunks::new();
        let memory_limited = self.backlog > self.params.memory_limit;
        while (self.qlen > self.params.limit || self.backlog > self.params.memory_limit)
            && (dropped.len() as u32) < self.params.drop_batch.max(1)
        {
            // `fq_codel_drop`: the flow with the largest backlog
            // (log-bucketed in Linux; exact here, same victim class).
            let Some(victim) = self
                .flows
                .iter()
                .enumerate()
                .filter(|(_, f)| !f.queue.is_empty())
                .max_by_key(|(_, f)| f.backlog)
                .map(|(i, _)| i)
            else {
                break;
            };
            let Some(head) = self.pop_head(victim) else {
                break;
            };
            dropped.push(head.pkt);
        }
        if !dropped.is_empty() {
            let n = dropped.len() as u32;
            self.stats.drop_overlimit = self.stats.drop_overlimit.wrapping_add(n);
            if memory_limited {
                self.stats.drop_overmemory = self.stats.drop_overmemory.wrapping_add(n);
            }
            self.stats.drops = self.stats.drops.wrapping_add(n);
        }
        Enqueued { dropped }
    }

    /// `fq_codel_dequeue`: DRR over `new_flows` then `old_flows`,
    /// per-flow CoDel (`codel_dequeue`) on the head packet. `mark`
    /// tries to ECN-mark a packet CoDel wants marked
    /// (`INET_ECN_set_ce`); failure drops it, as Linux does.
    pub fn dequeue(&mut self, now_ms: u64, mark: &mut dyn FnMut(&mut T) -> bool) -> Dequeued<T> {
        let policy = Policy::FqCodel(self.params.codel());
        let mut dropped = TcbChunks::new();
        loop {
            let Some(cur) = self.pick_flow() else {
                return Dequeued { pkt: None, dropped };
            };
            let flow = &mut self.flows[cur.flow];
            let Some(head) = flow.queue.front() else {
                self.retire_current();
                continue;
            };
            if flow.deficit <= 0 {
                // Quantum spent: to the tail of `old_flows`, next flow.
                self.current = None;
                flow.list = List::Old;
                self.old_flows.push_back(cur.flow);
                continue;
            }
            let sample = HeadSample {
                now_ms,
                enqueue_ms: head.enqueue_ms,
                backlog_bytes: flow.backlog as usize,
            };
            match policy.decide(&mut flow.codel, &sample) {
                Action::Send => {
                    let head = self.pop_head(cur.flow).expect("head checked");
                    self.flows[cur.flow].deficit -= head.len as i32;
                    if self.flows[cur.flow].queue.is_empty() {
                        self.retire_current();
                    }
                    return Dequeued {
                        pkt: Some(head.pkt),
                        dropped,
                    };
                }
                Action::MarkOrDrop => {
                    let marked = {
                        // No `front_mut` on the arena deque: pop,
                        // mark, and put the head back at the head.
                        let flow = &mut self.flows[cur.flow];
                        let mut head = flow.queue.pop_front().expect("head checked");
                        let marked = mark(&mut head.pkt);
                        flow.queue.push_front(head);
                        marked
                    };
                    let head = self.pop_head(cur.flow).expect("head checked");
                    if marked {
                        self.stats.ecn_mark = self.stats.ecn_mark.wrapping_add(1);
                        self.flows[cur.flow].deficit -= head.len as i32;
                        if self.flows[cur.flow].queue.is_empty() {
                            self.retire_current();
                        }
                        return Dequeued {
                            pkt: Some(head.pkt),
                            dropped,
                        };
                    }
                    self.note_codel_drop(cur.flow);
                    dropped.push(head.pkt);
                }
                Action::Drop => {
                    let head = self.pop_head(cur.flow).expect("head checked");
                    self.note_codel_drop(cur.flow);
                    dropped.push(head.pkt);
                }
            }
            if self.flows[cur.flow].queue.is_empty() {
                self.retire_current();
            }
        }
    }

    /// `qdisc_reset`: every queued packet, for the caller to drop.
    pub fn take_all(&mut self) -> TcbChunks<T> {
        let mut out = TcbChunks::new();
        for flow in &mut self.flows {
            while let Some(q) = flow.queue.pop_front() {
                out.push(q.pkt);
            }
            *flow = Flow::default();
        }
        self.new_flows.clear();
        self.old_flows.clear();
        self.current = None;
        self.qlen = 0;
        self.backlog = 0;
        out
    }

    fn note_codel_drop(&mut self, _flow: usize) {
        self.stats.drops = self.stats.drops.wrapping_add(1);
    }

    /// The flow to serve next, honouring new-flow priority: a queued
    /// new flow preempts an old flow mid-quantum (which goes back to
    /// the head of `old_flows` keeping its remaining deficit).
    fn pick_flow(&mut self) -> Option<Current> {
        if !self.new_flows.is_empty() {
            match self.current {
                Some(cur) if cur.from_new => return Some(cur),
                Some(cur) => {
                    self.flows[cur.flow].list = List::Old;
                    self.old_flows.push_front(cur.flow);
                    self.current = None;
                }
                None => {}
            }
        }
        if let Some(cur) = self.current {
            return Some(cur);
        }
        if let Some(idx) = self.new_flows.pop_front() {
            self.flows[idx].list = List::None;
            let cur = Current {
                flow: idx,
                from_new: true,
            };
            self.current = Some(cur);
            return Some(cur);
        }
        let idx = self.old_flows.pop_front()?;
        self.flows[idx].list = List::None;
        // A fresh DRR round for this flow.
        self.flows[idx].deficit += self.params.quantum as i32;
        let cur = Current {
            flow: idx,
            from_new: false,
        };
        self.current = Some(cur);
        Some(cur)
    }

    /// The current flow drained: leave dropping state, forget the
    /// deficit (it rejoins as a new flow with a full quantum).
    fn retire_current(&mut self) {
        if let Some(cur) = self.current.take() {
            let flow = &mut self.flows[cur.flow];
            flow.deficit = 0;
            flow.list = List::None;
            Policy::FqCodel(self.params.codel()).on_empty(&mut flow.codel);
        }
    }

    fn pop_head(&mut self, idx: usize) -> Option<Queued<T>> {
        let flow = &mut self.flows[idx];
        let head = flow.queue.pop_front()?;
        flow.backlog = flow.backlog.saturating_sub(head.len);
        self.qlen -= 1;
        self.backlog = self.backlog.saturating_sub(head.len);
        if flow.queue.is_empty() && self.current.is_none_or(|c| c.flow != idx) {
            // Drained by an overlimit drop while listed: unlist it so
            // dequeue never picks an empty flow. (The current flow is
            // retired by the dequeue loop instead.)
            match flow.list {
                List::New => self.new_flows.retain(|&i| i != idx),
                List::Old => self.old_flows.retain(|&i| i != idx),
                List::None => {}
            }
            flow.list = List::None;
            flow.deficit = 0;
        }
        Some(head)
    }
}

/// `INET_ECN_set_ce` on an ethernet frame: set the CE codepoint
/// (ECN field `0b11`) of an ECT IPv4/IPv6 packet, fixing the IPv4
/// header checksum. Returns false — the caller drops — for a
/// not-ECT packet or a non-IP frame, exactly as
/// `ip_ecn_set_ce` / `ipv6_ecn_set_ce` refuse. One 802.1Q/802.1ad
/// tag is skipped.
pub fn ecn_mark_ce(frame: &mut [u8]) -> bool {
    if frame.len() < 14 {
        return false;
    }
    let mut ethertype = u16::from_be_bytes([frame[12], frame[13]]);
    let mut off = 14;
    if matches!(ethertype, 0x8100 | 0x88a8) {
        if frame.len() < 18 {
            return false;
        }
        ethertype = u16::from_be_bytes([frame[16], frame[17]]);
        off = 18;
    }
    match ethertype {
        0x0800 => {
            // IPv4: TOS/ECN byte at +1, header checksum at +10.
            let Some(hdr) = frame.get_mut(off..off + 20) else {
                return false;
            };
            if hdr[0] >> 4 != 4 || hdr[1] & 0b11 == 0 {
                return false;
            }
            if hdr[1] & 0b11 == 0b11 {
                return true; // already CE
            }
            hdr[1] |= 0b11;
            let ihl = usize::from(hdr[0] & 0x0f) * 4;
            if ihl < 20 || frame.len() < off + ihl {
                return false;
            }
            frame[off + 10] = 0;
            frame[off + 11] = 0;
            let mut sum: u32 = 0;
            for pair in frame[off..off + ihl].chunks(2) {
                let hi = u32::from(pair[0]);
                let lo = u32::from(*pair.get(1).unwrap_or(&0));
                sum += (hi << 8) | lo;
            }
            while sum >> 16 != 0 {
                sum = (sum & 0xffff) + (sum >> 16);
            }
            let csum = !(sum as u16);
            frame[off + 10..off + 12].copy_from_slice(&csum.to_be_bytes());
            true
        }
        0x86dd => {
            // IPv6: traffic class spans the low nibble of byte 0 and
            // the high nibble of byte 1; ECN is its low two bits.
            let Some(hdr) = frame.get_mut(off..off + 40) else {
                return false;
            };
            if hdr[0] >> 4 != 6 {
                return false;
            }
            let ecn = (hdr[1] >> 4) & 0b11;
            if ecn == 0 {
                return false;
            }
            hdr[1] |= 0b11 << 4;
            true
        }
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::{vec, vec::Vec};

    fn params() -> FqCodelParams {
        FqCodelParams {
            flows: 16,
            quantum: 100,
            ..FqCodelParams::default()
        }
    }

    fn drain<T>(q: &mut FqCodelQueue<T>, now_ms: u64) -> Vec<T> {
        let mut out = Vec::new();
        loop {
            let d = q.dequeue(now_ms, &mut |_| false);
            assert!(d.dropped.is_empty());
            match d.pkt {
                Some(p) => out.push(p),
                None => return out,
            }
        }
    }

    #[test]
    fn linux_defaults() {
        let p = FqCodelParams::default();
        assert_eq!(
            (p.limit, p.flows, p.quantum, p.target_us, p.interval_us),
            (10_240, 1_024, 1_514, 5_000, 100_000)
        );
        assert!(p.ecn);
        assert_eq!(p.memory_limit, 32 * 1024 * 1024);
        assert_eq!(p.drop_batch, 64);
    }

    #[test]
    fn same_flow_is_fifo_and_hash_collides() {
        let mut q = FqCodelQueue::new(params());
        // Hashes 1 and 17 collide in a 16-flow table: one FIFO.
        q.enqueue(1, 60, 0, "a");
        q.enqueue(17, 60, 0, "b");
        q.enqueue(2, 60, 0, "c");
        assert_eq!(q.qlen(), 3);
        // The head of `new_flows` serves until its quantum (100) is
        // spent: two 60-byte packets, then the other new flow.
        assert_eq!(drain(&mut q, 0), vec!["a", "b", "c"]);
        assert_eq!(q.stats().new_flow_count, 2);
    }

    #[test]
    fn drr_shares_by_quantum() {
        let mut q = FqCodelQueue::new(params());
        for i in 0..4 {
            q.enqueue(1, 60, 0, ("a", i));
            q.enqueue(2, 60, 0, ("b", i));
        }
        // Quantum 100, 60-byte packets: a new flow serves two
        // (deficit 100 -> 40 -> -20) before joining `old_flows`;
        // old rounds add 100 to the carried deficit (80, then 20).
        let order: Vec<_> = drain(&mut q, 0).into_iter().map(|(f, _)| f).collect();
        assert_eq!(order, vec!["a", "a", "b", "b", "a", "a", "b", "b"]);
    }

    #[test]
    fn new_flow_preempts_old_flow() {
        // Quantum 100: the bulk flow spends it on two 60-byte
        // packets and joins `old_flows`; a sparse flow arriving
        // then is served before the bulk flow's next round.
        let mut q = FqCodelQueue::new(params());
        for i in 0..4 {
            q.enqueue(1, 60, 0, ("bulk", i));
        }
        assert_eq!(q.dequeue(0, &mut |_| false).pkt, Some(("bulk", 0)));
        assert_eq!(q.dequeue(0, &mut |_| false).pkt, Some(("bulk", 1)));
        q.enqueue(2, 60, 0, ("sparse", 0));
        assert_eq!(q.dequeue(0, &mut |_| false).pkt, Some(("sparse", 0)));
        assert_eq!(q.dequeue(0, &mut |_| false).pkt, Some(("bulk", 2)));
    }

    #[test]
    fn codel_drops_after_interval_above_target() {
        // ECN off, target 5ms interval 100ms (defaults): a standing
        // queue older than target+interval sheds its head.
        let mut q = FqCodelQueue::new(FqCodelParams {
            ecn: false,
            quantum: 100_000,
            ..params()
        });
        for i in 0..10 {
            q.enqueue(1, 1_000, 0, i);
        }
        // First dequeue at t=50 arms first_above (delay > target),
        // still sends.
        let d = q.dequeue(50, &mut |_| false);
        assert_eq!(d.pkt, Some(0));
        assert!(d.dropped.is_empty());
        // At t=200 the queue has stood above target for the whole
        // interval: CoDel drops the head, then sends the next.
        let d = q.dequeue(200, &mut |_| false);
        assert!(d.dropped.into_iter().eq([1]));
        assert_eq!(d.pkt, Some(2));
        assert_eq!(q.stats().drops, 1);
    }

    #[test]
    fn codel_marks_ect_and_drops_unmarkable() {
        let mut q = FqCodelQueue::new(FqCodelParams {
            quantum: 100_000,
            ..params()
        });
        for i in 0..10 {
            q.enqueue(1, 1_000, 0, i);
        }
        assert_eq!(q.dequeue(50, &mut |_| true).pkt, Some(0));
        // Mark succeeds: packet sent, ecn_mark counted, no drop.
        let d = q.dequeue(200, &mut |_| true);
        assert_eq!(d.pkt, Some(1));
        assert!(d.dropped.is_empty());
        assert_eq!(q.stats().ecn_mark, 1);
        // Mark fails (not-ECT): dropped instead, next packet sent
        // once the control law's drop_next has not yet come due...
        // (drop_next = 200 + 100/1; at t=250 it sends).
        let d = q.dequeue(250, &mut |_| false);
        assert_eq!(d.pkt, Some(2));
        assert!(d.dropped.is_empty());
    }

    #[test]
    fn overlimit_drops_from_longest_flow() {
        let mut q = FqCodelQueue::new(FqCodelParams {
            limit: 4,
            drop_batch: 2,
            ..params()
        });
        for i in 0..4 {
            q.enqueue(1, 1_000, 0, ("bulk", i));
        }
        // The 5th packet (a new sparse flow) pushes qlen over the
        // limit: the bulk flow's head is shed, not the newcomer.
        let e = q.enqueue(2, 60, 0, ("sparse", 0));
        assert!(e.dropped.into_iter().eq([("bulk", 0)]));
        assert_eq!(q.stats().drop_overlimit, 1);
        assert_eq!(q.qlen(), 4);
        // Memory limit likewise.
        let mut q = FqCodelQueue::new(FqCodelParams {
            memory_limit: 1_500,
            ..params()
        });
        q.enqueue(1, 1_000, 0, "a");
        let e = q.enqueue(1, 1_000, 0, "b");
        assert!(e.dropped.into_iter().eq(["a"]));
        assert_eq!(q.stats().drop_overmemory, 1);
    }

    #[test]
    fn take_all_drains_and_resets() {
        let mut q = FqCodelQueue::new(params());
        q.enqueue(1, 60, 0, "a");
        q.enqueue(2, 60, 0, "b");
        let mut all: Vec<_> = q.take_all().into_iter().collect();
        all.sort();
        assert_eq!(all, vec!["a", "b"]);
        assert_eq!(q.qlen(), 0);
        assert_eq!(q.dequeue(0, &mut |_| false).pkt, None);
    }

    fn eth_frame(ethertype: u16, payload: &[u8]) -> Vec<u8> {
        let mut f = vec![0u8; 14];
        f[12..14].copy_from_slice(&ethertype.to_be_bytes());
        f.extend_from_slice(payload);
        f
    }

    #[test]
    fn ecn_mark_ce_ipv4_fixes_checksum() {
        let mut ip = vec![0u8; 20];
        ip[0] = 0x45;
        ip[1] = 0x02; // DSCP 0, ECT(0)
        ip[8] = 64;
        let mut frame = eth_frame(0x0800, &ip);
        assert!(ecn_mark_ce(&mut frame));
        assert_eq!(frame[14 + 1] & 0b11, 0b11);
        // Header checksum now validates (sum folds to 0xffff).
        let mut sum: u32 = 0;
        for pair in frame[14..34].chunks(2) {
            sum += (u32::from(pair[0]) << 8) | u32::from(pair[1]);
        }
        while sum >> 16 != 0 {
            sum = (sum & 0xffff) + (sum >> 16);
        }
        assert_eq!(sum, 0xffff);
        // Not-ECT refuses.
        let mut ip = vec![0u8; 20];
        ip[0] = 0x45;
        let mut frame = eth_frame(0x0800, &ip);
        assert!(!ecn_mark_ce(&mut frame));
    }

    #[test]
    fn ecn_mark_ce_ipv6_and_vlan_and_non_ip() {
        let mut ip6 = vec![0u8; 40];
        ip6[0] = 0x60;
        ip6[1] = 0x10; // traffic class low nibble: ECT(1) in ECN bits
        let mut frame = eth_frame(0x86dd, &ip6);
        assert!(ecn_mark_ce(&mut frame));
        assert_eq!((frame[14 + 1] >> 4) & 0b11, 0b11);
        // VLAN-tagged IPv4 ECT.
        let mut ip = vec![0u8; 20];
        ip[0] = 0x45;
        ip[1] = 0x01; // ECT(1)
        let mut frame = eth_frame(0x8100, &[0, 1, 0x08, 0x00]);
        frame.extend_from_slice(&ip);
        assert!(ecn_mark_ce(&mut frame));
        assert_eq!(frame[18 + 1] & 0b11, 0b11);
        // ARP: not IP, refuse.
        let mut frame = eth_frame(0x0806, &[0u8; 28]);
        assert!(!ecn_mark_ce(&mut frame));
    }
}
