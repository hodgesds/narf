// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Related Linux source: net/sched/sch_fq.c (Eric Dumazet),
// include/uapi/linux/pkt_sched.h (TCA_FQ_*). See LICENSES.md.

//! `fq` ethernet qdisc queueing (Linux `net/sched/sch_fq.c`): per-flow
//! queues with deficit round-robin service and Earliest Departure Time
//! (EDT) pacing. A packet carries the earliest time it may leave
//! (`skb->tstamp` in Linux, stamped by TCP from its pacing rate — see
//! `crate::txq::pacing_rate` / `edt_stamp`); `fq` holds a flow whose
//! head packet's EDT is still in the future and serves other flows
//! meanwhile, so one paced flow never head-of-line blocks the queue.
//! The caller (`crate::txq`) owns frame storage, the clock, flow
//! hashing (`skb_get_hash`) and the watchdog timer that re-runs the
//! qdisc at the next EDT (`qdisc_watchdog`, CLOCK_MONOTONIC).
//!
//! This is the pacing prerequisite BBR needs: without an EDT-honouring
//! qdisc a congestion controller's pacing rate is only a number. BBR
//! itself is not implemented here.
//!
//! Linux defaults (`fq_init` / tc-fq(8)): limit 10000 packets,
//! flow_limit 100 packets, quantum 2 * psched_mtu (3028 bytes on
//! ethernet), initial_quantum 10 * psched_mtu (15140, so an IW10 burst
//! is not delayed), buckets 1024, pacing on, timer_slack 10 us,
//! horizon 10 s with drop. `TC_PRIO_CONTROL` packets take the internal
//! high-priority FIFO and are dequeued first, unpaced.
//!
//! Not modelled, and refused by the `tc` surface rather than accepted
//! and ignored: `maxrate` / `flow_max_rate` shaping, `orphan_mask`,
//! `low_rate_threshold`, `refill_delay`, `ce_threshold`, and the
//! 3-band WRR scheduling (`bands`/`priomap`/`weights`, Linux 6.8+):
//! service here is the single-class DRR fq had before bands. Flow
//! identity is the flow hash modulo `buckets` (Linux keeps an RB tree
//! per bucket keyed by socket; hash collisions share a queue here, as
//! in `crate::fq_codel`).

use alloc::collections::VecDeque;
use alloc::vec::Vec;

/// `TC_PRIO_CONTROL` (`include/uapi/linux/pkt_sched.h`): the priority
/// whose packets take fq's internal FIFO.
pub const TC_PRIO_CONTROL: u32 = 7;

/// `fq` parameters (`struct fq_sched_data` fields this queue keeps).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FqParams {
    /// Hard packet limit (`TCA_FQ_PLIMIT`, `sch->limit`).
    pub limit: u32,
    /// Per-flow packet limit (`TCA_FQ_FLOW_PLIMIT`).
    pub flow_limit: u32,
    /// DRR credit per round, bytes (`TCA_FQ_QUANTUM`).
    pub quantum: u32,
    /// Credit a new flow starts with, bytes (`TCA_FQ_INITIAL_QUANTUM`).
    pub initial_quantum: u32,
    /// Flow table size (`TCA_FQ_BUCKETS_LOG` carries log2 of it);
    /// rounded up to a power of two at construction.
    pub buckets: u32,
    /// Honour EDT (`TCA_FQ_RATE_ENABLE`; `tc ... fq pacing|nopacing`).
    /// Off, packets leave as DRR serves them whatever their EDT.
    pub pacing: bool,
    /// Watchdog slack, nanoseconds (`TCA_FQ_TIMER_SLACK`, microseconds
    /// on the wire): the timer may fire this late past the next EDT.
    pub timer_slack_ns: u32,
    /// Furthest EDT accepted at enqueue, nanoseconds from now
    /// (`TCA_FQ_HORIZON`, microseconds on the wire).
    pub horizon_ns: u64,
    /// Drop a packet beyond the horizon (`TCA_FQ_HORIZON_DROP`); off,
    /// its EDT is capped to the horizon instead.
    pub horizon_drop: bool,
}

impl Default for FqParams {
    /// Linux `fq_init` defaults (tc-fq(8)) for ethernet
    /// (`psched_mtu` 1514).
    fn default() -> Self {
        Self {
            limit: 10_000,
            flow_limit: 100,
            quantum: 2 * 1_514,
            initial_quantum: 10 * 1_514,
            buckets: 1_024,
            pacing: true,
            timer_slack_ns: 10_000,
            horizon_ns: 10_000_000_000,
            horizon_drop: true,
        }
    }
}

impl FqParams {
    /// NARF bound on the flow table, as in `crate::fq_codel`.
    pub const MAX_BUCKETS: u32 = 65_536;

    /// Whether `tc` may create/change to these parameters. A zero
    /// quantum would wedge DRR; Linux's `fq_change` policy bounds
    /// quantum likewise.
    pub fn validate(&self) -> Result<(), ()> {
        if !(256..=(1 << 20)).contains(&self.quantum)
            || self.initial_quantum == 0
            || self.buckets == 0
        {
            return Err(());
        }
        if self.buckets > Self::MAX_BUCKETS {
            return Err(());
        }
        Ok(())
    }
}

/// Counters (`struct tc_fq_qd_stats` fields this queue keeps).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct FqStats {
    /// `TC_PRIO_CONTROL` packets dequeued (`highprio_packets`).
    pub highprio_packets: u64,
    /// Times a dequeue found every queued flow throttled by EDT
    /// (`throttled`).
    pub throttled: u64,
    /// Enqueues dropped by `flow_limit` (`flows_plimit`).
    pub flows_plimit: u64,
    /// Enqueues dropped beyond the horizon (`horizon_drops`).
    pub horizon_drops: u64,
    /// Every packet the qdisc dropped (limit + flow_limit + horizon).
    pub drops: u64,
}

#[derive(Debug)]
struct Queued<T> {
    pkt: T,
    len: u32,
    /// Earliest departure, monotonic ns; 0 = send at once.
    edt_ns: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum List {
    None,
    New,
    Old,
}

#[derive(Debug)]
struct Flow<T> {
    queue: VecDeque<Queued<T>>,
    credit: i32,
    list: List,
}

impl<T> Default for Flow<T> {
    fn default() -> Self {
        Self {
            queue: VecDeque::new(),
            credit: 0,
            list: List::None,
        }
    }
}

/// The flow being served, and which list it came from (a new flow
/// preempts an old flow mid-quantum, as in `fq_codel`).
#[derive(Clone, Copy, Debug)]
struct Current {
    flow: usize,
    from_new: bool,
}

/// One `fq` instance: a transmit queue's worth of flow queues.
#[derive(Debug)]
pub struct FqQueue<T> {
    params: FqParams,
    flows: Vec<Flow<T>>,
    new_flows: VecDeque<usize>,
    old_flows: VecDeque<usize>,
    current: Option<Current>,
    /// `TC_PRIO_CONTROL` FIFO (`q->internal`).
    internal: VecDeque<Queued<T>>,
    qlen: u32,
    backlog: u32,
    stats: FqStats,
}

/// What a dequeue did: the packet to transmit, if one is due, and —
/// when packets wait only because their EDT is in the future — the
/// earliest such EDT, for the caller's watchdog (`fq_dequeue`'s
/// `qdisc_watchdog_schedule_ns`).
#[derive(Debug)]
pub struct Dequeued<T> {
    pub pkt: Option<T>,
    pub next_edt_ns: Option<u64>,
}

impl<T> FqQueue<T> {
    pub fn new(mut params: FqParams) -> Self {
        params.buckets = params.buckets.max(1).next_power_of_two();
        let flows = (0..params.buckets).map(|_| Flow::default()).collect();
        Self {
            params,
            flows,
            new_flows: VecDeque::new(),
            old_flows: VecDeque::new(),
            current: None,
            internal: VecDeque::new(),
            qlen: 0,
            backlog: 0,
            stats: FqStats::default(),
        }
    }

    pub fn params(&self) -> FqParams {
        self.params
    }

    /// `fq_change`: every parameter but `buckets` (the table is
    /// allocated at init; the `tc` surface refuses a buckets change
    /// on a live qdisc, as Linux only sizes it at load).
    pub fn set_params(&mut self, mut params: FqParams) {
        params.buckets = self.params.buckets;
        self.params = params;
    }

    pub fn qlen(&self) -> u32 {
        self.qlen
    }
    pub fn backlog(&self) -> u32 {
        self.backlog
    }
    pub fn stats(&self) -> FqStats {
        self.stats
    }
    /// `(active_flows, throttled_flows)` at `now_ns`, for
    /// `tc_fq_qd_stats`: flows holding packets, and of those the ones
    /// whose head EDT is still in the future.
    pub fn flow_counts(&self, now_ns: u64) -> (u32, u32) {
        let mut active = 0;
        let mut throttled = 0;
        for flow in &self.flows {
            if let Some(head) = flow.queue.front() {
                active += 1;
                if self.params.pacing && head.edt_ns > now_ns {
                    throttled += 1;
                }
            }
        }
        (active, throttled)
    }

    /// `fq_enqueue`: classify by flow hash (`skb_get_hash`), or into
    /// the internal FIFO for `TC_PRIO_CONTROL`. The packet is given
    /// back (`NET_XMIT_DROP`) when the queue is at `limit`, its flow
    /// at `flow_limit`, or its EDT beyond the horizon with
    /// `horizon_drop`; beyond-horizon without drop caps the EDT.
    #[allow(clippy::result_large_err)]
    pub fn enqueue(
        &mut self,
        hash: u32,
        priority: u32,
        len: u32,
        edt_ns: u64,
        now_ns: u64,
        pkt: T,
    ) -> Result<(), T> {
        if self.qlen >= self.params.limit {
            self.stats.drops = self.stats.drops.wrapping_add(1);
            return Err(pkt);
        }
        let mut edt_ns = edt_ns;
        if self.params.pacing && edt_ns > now_ns.saturating_add(self.params.horizon_ns) {
            if self.params.horizon_drop {
                self.stats.horizon_drops = self.stats.horizon_drops.wrapping_add(1);
                self.stats.drops = self.stats.drops.wrapping_add(1);
                return Err(pkt);
            }
            edt_ns = now_ns.saturating_add(self.params.horizon_ns);
        }
        if priority & crate::txq::TC_PRIO_MAX == TC_PRIO_CONTROL {
            self.internal.push_back(Queued {
                pkt,
                len,
                edt_ns: 0,
            });
            self.qlen += 1;
            self.backlog = self.backlog.saturating_add(len);
            return Ok(());
        }
        let idx = (hash as usize) & (self.flows.len() - 1);
        if self.flows[idx].queue.len() as u32 >= self.params.flow_limit {
            self.stats.flows_plimit = self.stats.flows_plimit.wrapping_add(1);
            self.stats.drops = self.stats.drops.wrapping_add(1);
            return Err(pkt);
        }
        let flow = &mut self.flows[idx];
        if flow.queue.is_empty()
            && flow.list == List::None
            && self.current.is_none_or(|c| c.flow != idx)
        {
            flow.list = List::New;
            flow.credit = self.params.initial_quantum as i32;
            self.new_flows.push_back(idx);
        }
        flow.queue.push_back(Queued { pkt, len, edt_ns });
        self.qlen += 1;
        self.backlog = self.backlog.saturating_add(len);
        Ok(())
    }

    /// `fq_dequeue`: the internal FIFO first; then DRR over
    /// `new_flows` then `old_flows`, skipping flows whose head EDT is
    /// in the future (they stay queued; the earliest such EDT is
    /// reported for the watchdog). A flow whose credit is spent goes
    /// to the tail of `old_flows` and is refilled by `quantum` on its
    /// next round. When nothing is due but packets wait on EDT, that
    /// is one `throttled` episode (Linux `stat_throttled`, and the
    /// qdisc's `overlimits`).
    pub fn dequeue(&mut self, now_ns: u64) -> Dequeued<T> {
        loop {
            let d = self.dequeue_once(now_ns);
            if d.pkt.is_some() || d.next_edt_ns.is_some() || self.qlen == 0 {
                return d;
            }
            // Only spent-credit flows remain (a packet larger than
            // the quantum left a deficit deeper than one refill):
            // another DRR round refills them, as Linux cycling the
            // flow through `old_flows` does. Bounded: each round
            // adds `quantum` of credit.
        }
    }

    fn dequeue_once(&mut self, now_ns: u64) -> Dequeued<T> {
        if let Some(head) = self.internal.pop_front() {
            self.qlen -= 1;
            self.backlog = self.backlog.saturating_sub(head.len);
            self.stats.highprio_packets = self.stats.highprio_packets.wrapping_add(1);
            return Dequeued {
                pkt: Some(head.pkt),
                next_edt_ns: self.next_edt(now_ns),
            };
        }
        // Flows skipped this call because their head is throttled;
        // each is looked at once, so a queue of only throttled flows
        // terminates with the earliest EDT.
        let mut skipped: Vec<usize> = Vec::new();
        let mut next_edt: Option<u64> = None;
        loop {
            let Some(cur) = self.pick_flow(&skipped) else {
                break;
            };
            let flow = &mut self.flows[cur.flow];
            let Some(head) = flow.queue.front() else {
                self.retire_current();
                continue;
            };
            if self.params.pacing && head.edt_ns > now_ns {
                next_edt = Some(next_edt.map_or(head.edt_ns, |e| e.min(head.edt_ns)));
                // Park it back on its list; another flow may be due.
                self.current = None;
                let list = if cur.from_new { List::New } else { List::Old };
                flow.list = list;
                match list {
                    List::New => self.new_flows.push_back(cur.flow),
                    _ => self.old_flows.push_back(cur.flow),
                }
                skipped.push(cur.flow);
                continue;
            }
            if flow.credit <= 0 {
                self.current = None;
                flow.list = List::Old;
                self.old_flows.push_back(cur.flow);
                // A spent-credit flow is not throttled; but if every
                // remaining flow is spent or skipped we must not spin:
                // old-flow rounds refill on pick, so only a flow
                // already skipped this call can loop. Mark it.
                if skipped.contains(&cur.flow) {
                    break;
                }
                skipped.push(cur.flow);
                continue;
            }
            let head = self.pop_head(cur.flow).expect("head checked");
            self.flows[cur.flow].credit -= head.len as i32;
            if self.flows[cur.flow].queue.is_empty() {
                self.retire_current();
            }
            return Dequeued {
                pkt: Some(head.pkt),
                next_edt_ns: next_edt.or_else(|| self.next_edt(now_ns)),
            };
        }
        if next_edt.is_some() {
            self.stats.throttled = self.stats.throttled.wrapping_add(1);
        }
        Dequeued {
            pkt: None,
            next_edt_ns: next_edt,
        }
    }

    /// The earliest future head EDT among queued flows, if pacing.
    /// The earliest future head EDT among queued flows, if pacing
    /// (`time_next_delayed_flow` is this minus now).
    pub fn next_edt(&self, now_ns: u64) -> Option<u64> {
        if !self.params.pacing {
            return None;
        }
        self.flows
            .iter()
            .filter_map(|f| f.queue.front())
            .map(|h| h.edt_ns)
            .filter(|&e| e > now_ns)
            .min()
    }

    /// `qdisc_reset`: every queued packet, for the caller to drop.
    pub fn take_all(&mut self) -> Vec<T> {
        let mut out = Vec::with_capacity(self.qlen as usize);
        out.extend(self.internal.drain(..).map(|q| q.pkt));
        for flow in &mut self.flows {
            out.extend(flow.queue.drain(..).map(|q| q.pkt));
            *flow = Flow::default();
        }
        self.new_flows.clear();
        self.old_flows.clear();
        self.current = None;
        self.qlen = 0;
        self.backlog = 0;
        out
    }

    /// The flow to serve next, honouring new-flow priority and never
    /// re-picking a flow in `skipped` (throttled or spent this call)
    /// while another listed flow remains.
    fn pick_flow(&mut self, skipped: &[usize]) -> Option<Current> {
        if let Some(cur) = self.current {
            if skipped.contains(&cur.flow) {
                self.current = None;
            } else {
                // A queued new flow preempts an old flow mid-quantum,
                // unless every queued new flow was already skipped.
                let new_waiting = self.new_flows.iter().any(|i| !skipped.contains(i));
                if cur.from_new || !new_waiting {
                    return Some(cur);
                }
                self.flows[cur.flow].list = List::Old;
                self.old_flows.push_front(cur.flow);
                self.current = None;
            }
        }
        for from_new in [true, false] {
            let list = if from_new {
                &mut self.new_flows
            } else {
                &mut self.old_flows
            };
            let Some(pos) = list.iter().position(|i| !skipped.contains(i)) else {
                continue;
            };
            let idx = list.remove(pos).expect("position checked");
            self.flows[idx].list = List::None;
            if !from_new {
                // A fresh DRR round for this flow.
                self.flows[idx].credit += self.params.quantum as i32;
            }
            let cur = Current {
                flow: idx,
                from_new,
            };
            self.current = Some(cur);
            return Some(cur);
        }
        None
    }

    fn retire_current(&mut self) {
        if let Some(cur) = self.current.take() {
            let flow = &mut self.flows[cur.flow];
            flow.credit = 0;
            flow.list = List::None;
        }
    }

    fn pop_head(&mut self, idx: usize) -> Option<Queued<T>> {
        let flow = &mut self.flows[idx];
        let head = flow.queue.pop_front()?;
        self.qlen -= 1;
        self.backlog = self.backlog.saturating_sub(head.len);
        if flow.queue.is_empty() && self.current.is_none_or(|c| c.flow != idx) {
            match flow.list {
                List::New => self.new_flows.retain(|&i| i != idx),
                List::Old => self.old_flows.retain(|&i| i != idx),
                List::None => {}
            }
            flow.list = List::None;
            flow.credit = 0;
        }
        Some(head)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;

    fn params() -> FqParams {
        FqParams {
            buckets: 16,
            quantum: 100,
            initial_quantum: 100,
            ..FqParams::default()
        }
    }

    #[test]
    fn linux_defaults() {
        let p = FqParams::default();
        assert_eq!(
            (
                p.limit,
                p.flow_limit,
                p.quantum,
                p.initial_quantum,
                p.buckets
            ),
            (10_000, 100, 3_028, 15_140, 1_024)
        );
        assert!(p.pacing && p.horizon_drop);
        assert_eq!(p.timer_slack_ns, 10_000);
        assert_eq!(p.horizon_ns, 10_000_000_000);
    }

    #[test]
    fn edt_holds_packet_until_due() {
        let mut q = FqQueue::new(params());
        q.enqueue(1, 0, 60, 1_000, 0, "paced").unwrap();
        // Not due: nothing leaves, watchdog told the EDT.
        let d = q.dequeue(500);
        assert_eq!(d.pkt, None);
        assert_eq!(d.next_edt_ns, Some(1_000));
        assert_eq!(q.stats().throttled, 1);
        // Due at its EDT.
        let d = q.dequeue(1_000);
        assert_eq!(d.pkt, Some("paced"));
        assert_eq!(d.next_edt_ns, None);
    }

    #[test]
    fn throttled_flow_does_not_block_other_flows() {
        let mut q = FqQueue::new(params());
        q.enqueue(1, 0, 60, 10_000, 0, "slow").unwrap();
        q.enqueue(2, 0, 60, 0, 0, "fast").unwrap();
        // The throttled flow is first in new_flows, but the due flow
        // is served now; the watchdog still learns the slow EDT.
        let d = q.dequeue(0);
        assert_eq!(d.pkt, Some("fast"));
        assert_eq!(d.next_edt_ns, Some(10_000));
        assert_eq!(q.dequeue(0).pkt, None);
        assert_eq!(q.dequeue(10_000).pkt, Some("slow"));
    }

    #[test]
    fn pacing_off_ignores_edt() {
        let mut q = FqQueue::new(FqParams {
            pacing: false,
            ..params()
        });
        q.enqueue(1, 0, 60, 1_000_000, 0, "now").unwrap();
        assert_eq!(q.dequeue(0).pkt, Some("now"));
    }

    #[test]
    fn drr_shares_by_quantum_and_initial_quantum() {
        // Initial quantum 250: credit is tested before each packet,
        // so a new flow bursts five 60-byte packets (250 -> -50)
        // before its credit is spent; a round of quantum 100 then
        // refills it to 50, good for one more.
        let mut q = FqQueue::new(FqParams {
            initial_quantum: 250,
            ..params()
        });
        for i in 0..6 {
            q.enqueue(1, 0, 60, 0, 0, ("a", i)).unwrap();
            q.enqueue(2, 0, 60, 0, 0, ("b", i)).unwrap();
        }
        let mut order = Vec::new();
        while let Some(p) = q.dequeue(0).pkt {
            order.push(p.0);
        }
        assert_eq!(
            order,
            vec!["a", "a", "a", "a", "a", "b", "b", "b", "b", "b", "a", "b"]
        );
    }

    #[test]
    fn control_priority_bypasses_pacing_and_flows() {
        let mut q = FqQueue::new(params());
        q.enqueue(1, 0, 60, 0, 0, "data").unwrap();
        q.enqueue(2, TC_PRIO_CONTROL, 60, 999_999, 0, "ctrl")
            .unwrap();
        assert_eq!(q.dequeue(0).pkt, Some("ctrl"));
        assert_eq!(q.dequeue(0).pkt, Some("data"));
        assert_eq!(q.stats().highprio_packets, 1);
    }

    #[test]
    fn limit_flow_limit_and_horizon_drop() {
        let mut q = FqQueue::new(FqParams {
            limit: 3,
            flow_limit: 2,
            ..params()
        });
        q.enqueue(1, 0, 60, 0, 0, "a").unwrap();
        q.enqueue(1, 0, 60, 0, 0, "b").unwrap();
        // flow_limit: the third packet of the flow is dropped.
        assert_eq!(q.enqueue(1, 0, 60, 0, 0, "c"), Err("c"));
        assert_eq!(q.stats().flows_plimit, 1);
        q.enqueue(2, 0, 60, 0, 0, "d").unwrap();
        // limit: the queue is full.
        assert_eq!(q.enqueue(3, 0, 60, 0, 0, "e"), Err("e"));
        assert_eq!(q.stats().drops, 2);
        // Horizon: EDT beyond now + horizon drops (default policy)...
        let mut q = FqQueue::new(FqParams {
            horizon_ns: 1_000,
            ..params()
        });
        assert_eq!(q.enqueue(1, 0, 60, 2_000, 0, "far"), Err("far"));
        assert_eq!(q.stats().horizon_drops, 1);
        // ...or caps the EDT when horizon_drop is off.
        let mut q = FqQueue::new(FqParams {
            horizon_ns: 1_000,
            horizon_drop: false,
            ..params()
        });
        q.enqueue(1, 0, 60, 2_000, 0, "capped").unwrap();
        assert_eq!(q.dequeue(999).pkt, None);
        assert_eq!(q.dequeue(1_000).pkt, Some("capped"));
    }

    #[test]
    fn take_all_drains_and_resets() {
        let mut q = FqQueue::new(params());
        q.enqueue(1, 0, 60, 0, 0, "a").unwrap();
        q.enqueue(2, TC_PRIO_CONTROL, 60, 0, 0, "b").unwrap();
        let mut all = q.take_all();
        all.sort();
        assert_eq!(all, vec!["a", "b"]);
        assert_eq!(q.qlen(), 0);
        assert_eq!(q.dequeue(0).pkt, None);
    }
}
