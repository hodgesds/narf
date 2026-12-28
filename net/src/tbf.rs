// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Related Linux source: net/sched/sch_tbf.c,
// include/uapi/linux/pkt_sched.h (struct tc_tbf_qopt). See LICENSES.md.

//! `tbf` token-bucket qdisc core (Linux `net/sched/sch_tbf.c`,
//! #4328 slice 1; refiled from #4091, whose slice 1 #4202 landed
//! this file as an empty stub).
//!
//! One FIFO shaped by a token bucket: tokens refill at `rate`
//! bytes/s up to the `burst` bucket depth, and a packet leaves
//! only while the bucket is non-negative, charged its length —
//! so an idle queue may burst `burst` bytes (plus the packet
//! that takes the bucket negative, as in Linux, where the check
//! is `tokens >= 0` before the charge) and a busy queue is paced
//! to `rate`. The optional `peakrate` bucket (depth `peak_burst`,
//! Linux `minburst`, normally one MTU) bounds the instantaneous
//! rate the same way, so a burst cannot leave back-to-back
//! faster than `peakrate` however many rate tokens it holds.
//!
//! The caller (`crate::txq`, in the sequenced graft slice) owns
//! frame storage, the clock and the watchdog timer: `dequeue`
//! reports the earliest time the head packet may leave, which is
//! what Linux arms `qdisc_watchdog` with. Queueing is bounded by
//! `limit` backlog bytes (Linux `limit`, derived by `tc` from
//! `latency` when the user gives latency instead); an enqueue
//! past it drops.
//!
//! Not modelled here, and refused by the future `tc` surface
//! rather than accepted and ignored: the classful graft
//! (`tbf` as a class of htb/prio), `mpu` minimum packet size
//! accounting, and link-layer overhead (`linklayer`/`overhead`
//! rate tables). Packet length is charged as given.

use alloc::vec::Vec;
use narf_lib::tcb_arena::TcbDeque;

/// `tbf` parameters (`struct tc_tbf_qopt` fields this queue
/// keeps; rates are bytes/s, as Linux's `psched_ratecfg`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TbfParams {
    /// Sustained rate, bytes/s (`rate`).
    pub rate: u32,
    /// Peak rate, bytes/s (`peakrate`); 0 = no peak bucket.
    pub peakrate: u32,
    /// Token bucket depth, bytes (`burst`/`buffer`).
    pub burst: u32,
    /// Peak bucket depth, bytes (`minburst`, normally the MTU);
    /// ignored without `peakrate`.
    pub peak_burst: u32,
    /// Backlog limit, bytes (`limit`).
    pub limit: u32,
}

impl Default for TbfParams {
    /// A 1 Gbit/s shaper with a 10 ms burst and 100 ms queue:
    /// the shape `tc qdisc add tbf rate 1gbit burst 1250k
    /// latency 100ms` describes. Linux has no default tbf (tc
    /// requires a rate); this is only a starting point for the
    /// graft slice, not a claimed Linux default.
    fn default() -> Self {
        Self {
            rate: 125_000_000,
            peakrate: 0,
            burst: 1_250_000,
            peak_burst: 1_514,
            limit: 12_500_000,
        }
    }
}

impl TbfParams {
    /// Whether `tc` may create/change to these parameters.
    /// Linux `tbf_change` refuses a zero rate/burst/limit, and a
    /// peakrate below the rate can never be satisfied by the
    /// rate bucket's refill, so it is refused rather than
    /// silently shaping to the peakrate alone.
    pub fn validate(&self) -> Result<(), ()> {
        if self.rate == 0 || self.burst == 0 || self.limit == 0 {
            return Err(());
        }
        if self.peakrate != 0 && (self.peakrate < self.rate || self.peak_burst == 0) {
            return Err(());
        }
        Ok(())
    }
}

/// Counters (the `tbf` half of `struct tc_stats`/`gnet_stats`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct TbfStats {
    /// Enqueues dropped past `limit`.
    pub drops: u64,
    /// Dequeues that found the head throttled by an empty
    /// bucket (Linux `overlimits`).
    pub overlimits: u64,
}

#[derive(Debug)]
struct Queued<T> {
    pkt: T,
    len: u32,
}

/// One token bucket: `tokens` bytes (negative while a burst
/// debt is repaid), refilled lazily from the caller's clock.
#[derive(Clone, Copy, Debug)]
struct Bucket {
    tokens: i64,
    /// Sub-byte refill remainder, in byte-nanoseconds modulo
    /// 1 s, so a low rate does not lose its fractional tokens
    /// to truncation on every refill.
    remainder: u64,
    last_ns: Option<u64>,
}

impl Bucket {
    fn full(depth: u32) -> Self {
        Self {
            tokens: i64::from(depth),
            remainder: 0,
            last_ns: None,
        }
    }

    fn refill(&mut self, rate: u32, depth: u32, now_ns: u64) {
        let Some(last) = self.last_ns else {
            self.last_ns = Some(now_ns);
            return;
        };
        if now_ns <= last {
            return;
        }
        let dt = u128::from(now_ns - last);
        self.last_ns = Some(now_ns);
        // Bytes earned, with the previous fraction carried in.
        let earned = u128::from(rate) * dt + u128::from(self.remainder);
        self.remainder = (earned % 1_000_000_000) as u64;
        let bytes = (earned / 1_000_000_000).min(u128::from(u64::MAX)) as u64;
        self.tokens = self
            .tokens
            .saturating_add(i64::try_from(bytes).unwrap_or(i64::MAX))
            .min(i64::from(depth));
    }

    /// Nanoseconds until the bucket is non-negative again
    /// (0 when it already is): the watchdog delay for this
    /// bucket alone, rounded up so the timer never fires early.
    fn wait_ns(&self, rate: u32) -> u64 {
        if self.tokens >= 0 {
            return 0;
        }
        let debt = u128::try_from(-i128::from(self.tokens)).unwrap_or(0);
        // ceil(debt * 1e9 / rate), less the carried fraction.
        let need = debt * 1_000_000_000;
        let need = need.saturating_sub(u128::from(self.remainder));
        let rate = u128::from(rate.max(1));
        u64::try_from(need.div_ceil(rate)).unwrap_or(u64::MAX)
    }
}

/// One `tbf` instance: a transmit queue's worth of FIFO.
#[derive(Debug)]
pub struct TbfQueue<T> {
    params: TbfParams,
    queue: TcbDeque<Queued<T>>,
    backlog: u32,
    bucket: Bucket,
    peak_bucket: Bucket,
    stats: TbfStats,
}

/// What a dequeue did: the packet to transmit, if the buckets
/// allow it, and — when the head waits on tokens — the earliest
/// time it may leave, for the caller's watchdog
/// (`tbf_dequeue`'s `qdisc_watchdog_schedule_ns`).
#[derive(Debug)]
pub struct Dequeued<T> {
    pub pkt: Option<T>,
    pub next_ns: Option<u64>,
}

impl<T> TbfQueue<T> {
    /// A fresh queue with full buckets: Linux starts `tbf` able
    /// to burst (`tokens = buffer` at init), so the first
    /// `burst` bytes are not paced.
    pub fn new(params: TbfParams) -> Self {
        Self {
            bucket: Bucket::full(params.burst),
            peak_bucket: Bucket::full(params.peak_burst),
            params,
            queue: TcbDeque::new(),
            backlog: 0,
            stats: TbfStats::default(),
        }
    }

    pub fn params(&self) -> TbfParams {
        self.params
    }

    /// `tbf_change`: new parameters on a live queue. Tokens are
    /// clamped to the new depths; a debt is kept, so shrinking
    /// the burst does not forgive shaping already owed.
    pub fn set_params(&mut self, params: TbfParams) {
        self.params = params;
        self.bucket.tokens = self.bucket.tokens.min(i64::from(params.burst));
        self.peak_bucket.tokens = self.peak_bucket.tokens.min(i64::from(params.peak_burst));
    }

    pub fn qlen(&self) -> u32 {
        self.queue.len() as u32
    }
    pub fn backlog(&self) -> u32 {
        self.backlog
    }
    pub fn stats(&self) -> TbfStats {
        self.stats
    }

    /// `tbf_enqueue`: queue while the backlog stays within
    /// `limit`; past it the packet is given back
    /// (`NET_XMIT_DROP`) and counted.
    #[allow(clippy::result_large_err)]
    pub fn enqueue(&mut self, len: u32, pkt: T) -> Result<(), T> {
        if u64::from(self.backlog) + u64::from(len) > u64::from(self.params.limit) {
            self.stats.drops = self.stats.drops.wrapping_add(1);
            return Err(pkt);
        }
        self.backlog = self.backlog.saturating_add(len);
        self.queue.push_back(Queued { pkt, len });
        Ok(())
    }

    /// Earliest time the head packet may leave at `now_ns`
    /// (`now_ns` itself when it may leave at once, `None` when
    /// the queue is empty): the watchdog deadline without
    /// dequeuing.
    pub fn next_ns(&mut self, now_ns: u64) -> Option<u64> {
        self.queue.front()?;
        self.refill(now_ns);
        Some(now_ns.saturating_add(self.wait_ns()))
    }

    /// `tbf_dequeue`: refill both buckets to `now_ns`; the head
    /// leaves iff both are non-negative, charged its length to
    /// each. Otherwise it stays queued, `overlimits` counts the
    /// throttled episode, and the watchdog time is reported.
    pub fn dequeue(&mut self, now_ns: u64) -> Dequeued<T> {
        if self.queue.is_empty() {
            return Dequeued {
                pkt: None,
                next_ns: None,
            };
        }
        self.refill(now_ns);
        let wait = self.wait_ns();
        if wait > 0 {
            self.stats.overlimits = self.stats.overlimits.wrapping_add(1);
            return Dequeued {
                pkt: None,
                next_ns: Some(now_ns.saturating_add(wait)),
            };
        }
        let head = self.queue.pop_front().expect("head checked");
        self.backlog = self.backlog.saturating_sub(head.len);
        self.bucket.tokens -= i64::from(head.len);
        if self.params.peakrate != 0 {
            self.peak_bucket.tokens -= i64::from(head.len);
        }
        // The next head's deadline, if it must wait for refill.
        let next_ns = if self.queue.is_empty() {
            None
        } else {
            Some(now_ns.saturating_add(self.wait_ns()))
        };
        Dequeued {
            pkt: Some(head.pkt),
            next_ns,
        }
    }

    /// `qdisc_reset`: every queued packet, for the caller to
    /// drop; buckets refill to full, as at init.
    pub fn take_all(&mut self) -> Vec<T> {
        let mut out: Vec<T> = Vec::new();
        while let Some(q) = self.queue.pop_front() {
            out.push(q.pkt);
        }
        self.backlog = 0;
        self.bucket = Bucket::full(self.params.burst);
        self.peak_bucket = Bucket::full(self.params.peak_burst);
        out
    }

    fn refill(&mut self, now_ns: u64) {
        self.bucket
            .refill(self.params.rate, self.params.burst, now_ns);
        if self.params.peakrate != 0 {
            self.peak_bucket
                .refill(self.params.peakrate, self.params.peak_burst, now_ns);
        }
    }

    /// Wait for the slower of the two buckets.
    fn wait_ns(&self) -> u64 {
        let wait = self.bucket.wait_ns(self.params.rate);
        if self.params.peakrate == 0 {
            wait
        } else {
            wait.max(self.peak_bucket.wait_ns(self.params.peakrate))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;

    /// 1000 bytes/s, 300-byte burst, 10 kB queue: one 100-byte
    /// packet per 100 ms once the burst is spent.
    fn params() -> TbfParams {
        TbfParams {
            rate: 1_000,
            peakrate: 0,
            burst: 300,
            peak_burst: 100,
            limit: 10_000,
        }
    }

    #[test]
    fn validate_refuses_zero_and_peak_below_rate() {
        assert!(params().validate().is_ok());
        assert!(TbfParams {
            rate: 0,
            ..params()
        }
        .validate()
        .is_err());
        assert!(TbfParams {
            burst: 0,
            ..params()
        }
        .validate()
        .is_err());
        assert!(TbfParams {
            limit: 0,
            ..params()
        }
        .validate()
        .is_err());
        assert!(TbfParams {
            peakrate: 999,
            ..params()
        }
        .validate()
        .is_err());
        assert!(TbfParams {
            peakrate: 2_000,
            peak_burst: 0,
            ..params()
        }
        .validate()
        .is_err());
        assert!(TbfParams {
            peakrate: 2_000,
            ..params()
        }
        .validate()
        .is_ok());
    }

    #[test]
    fn burst_then_pace_at_rate() {
        let mut q = TbfQueue::new(params());
        for i in 0..6 {
            q.enqueue(100, i).unwrap();
        }
        // Full bucket (300): packets leave while tokens >= 0,
        // i.e. four 100-byte packets (300 -> -100), as Linux.
        for i in 0..4 {
            assert_eq!(q.dequeue(0).pkt, Some(i));
        }
        // Debt 100 bytes at 1000 B/s: next packet at 100 ms.
        let d = q.dequeue(0);
        assert_eq!(d.pkt, None);
        assert_eq!(d.next_ns, Some(100_000_000));
        assert_eq!(q.stats().overlimits, 1);
        assert_eq!(q.dequeue(99_999_999).pkt, None);
        assert_eq!(q.dequeue(100_000_000).pkt, Some(4));
        // Charged again: packet 5 waits another 100 ms.
        assert_eq!(q.next_ns(100_000_000), Some(200_000_000));
        assert_eq!(q.dequeue(200_000_000).pkt, Some(5));
        assert_eq!(q.qlen(), 0);
        assert_eq!(q.dequeue(200_000_000).next_ns, None);
    }

    #[test]
    fn idle_refill_caps_at_burst() {
        let mut q = TbfQueue::new(params());
        for i in 0..8 {
            q.enqueue(100, i).unwrap();
        }
        for _ in 0..4 {
            q.dequeue(0).pkt.unwrap();
        }
        // An hour idle earns no more than the 300-byte bucket:
        // four packets burst again, then pacing resumes.
        let t = 3_600_000_000_000;
        for i in 4..8 {
            assert_eq!(q.dequeue(t).pkt, Some(i));
        }
        q.enqueue(100, 8).unwrap();
        assert_eq!(q.dequeue(t).pkt, None);
        assert_eq!(q.dequeue(t + 100_000_000).pkt, Some(8));
    }

    #[test]
    fn peakrate_spaces_a_burst() {
        // Rate bucket alone would burst four packets at once;
        // peakrate 2000 B/s with a 100-byte peak bucket lets
        // two out (100 -> -100) and spaces the rest 50 ms apart.
        let mut q = TbfQueue::new(TbfParams {
            peakrate: 2_000,
            ..params()
        });
        for i in 0..4 {
            q.enqueue(100, i).unwrap();
        }
        assert_eq!(q.dequeue(0).pkt, Some(0));
        assert_eq!(q.dequeue(0).pkt, Some(1));
        let d = q.dequeue(0);
        assert_eq!(d.pkt, None);
        assert_eq!(d.next_ns, Some(50_000_000));
        assert_eq!(q.dequeue(50_000_000).pkt, Some(2));
        assert_eq!(q.dequeue(100_000_000).pkt, Some(3));
    }

    #[test]
    fn limit_drops_past_backlog() {
        let mut q = TbfQueue::new(TbfParams {
            limit: 250,
            ..params()
        });
        q.enqueue(100, "a").unwrap();
        q.enqueue(100, "b").unwrap();
        // 200 + 100 > 250: dropped and counted, queue unchanged.
        assert_eq!(q.enqueue(100, "c"), Err("c"));
        assert_eq!(q.stats().drops, 1);
        assert_eq!(q.backlog(), 200);
        assert_eq!(q.dequeue(0).pkt, Some("a"));
        q.enqueue(100, "c").unwrap();
        assert_eq!(q.backlog(), 200);
    }

    #[test]
    fn oversize_packet_leaves_then_debt_is_repaid() {
        // A packet larger than the burst still leaves once the
        // bucket is full (tokens >= 0 check), then the next
        // packet waits for the whole debt: (1000 - 300) bytes
        // at 1000 B/s is 700 ms.
        let mut q = TbfQueue::new(params());
        q.enqueue(1_000, "big").unwrap();
        q.enqueue(100, "next").unwrap();
        assert_eq!(q.dequeue(0).pkt, Some("big"));
        assert_eq!(q.next_ns(0), Some(700_000_000));
        assert_eq!(q.dequeue(699_999_999).pkt, None);
        assert_eq!(q.dequeue(700_000_000).pkt, Some("next"));
    }

    #[test]
    fn fractional_refill_is_not_lost() {
        // 3 B/s: a 1-byte debt is repaid after ceil(1e9/3) ns,
        // and repeated short refills accumulate the fraction
        // instead of truncating to zero each time.
        let mut q = TbfQueue::new(TbfParams {
            rate: 3,
            burst: 1,
            peak_burst: 1,
            limit: 100,
            ..params()
        });
        q.enqueue(2, "a").unwrap();
        q.enqueue(1, "b").unwrap();
        assert_eq!(q.dequeue(0).pkt, Some("a")); // tokens 1 -> -1
        for t in [100_000_000, 200_000_000, 300_000_000] {
            assert_eq!(q.dequeue(t).pkt, None);
        }
        assert_eq!(q.dequeue(333_333_334).pkt, Some("b"));
    }

    #[test]
    fn set_params_clamps_tokens_keeps_debt() {
        let mut q = TbfQueue::new(params());
        q.enqueue(100, "a").unwrap();
        q.enqueue(100, "b").unwrap();
        // Shrink the burst below the full bucket: tokens clamp
        // 300 -> 100, so "a" leaves (100 -> 0), "b" leaves on
        // the >= 0 check (0 -> -100), and "c" waits 100 ms.
        q.set_params(TbfParams {
            burst: 100,
            ..params()
        });
        assert_eq!(q.dequeue(0).pkt, Some("a"));
        assert_eq!(q.dequeue(0).pkt, Some("b"));
        q.enqueue(100, "c").unwrap();
        assert_eq!(q.next_ns(0), Some(100_000_000));
    }

    #[test]
    fn take_all_drains_and_refills() {
        let mut q = TbfQueue::new(params());
        for i in 0..6 {
            q.enqueue(100, i).unwrap();
        }
        for _ in 0..4 {
            q.dequeue(0).pkt.unwrap();
        }
        assert_eq!(q.take_all(), vec![4, 5]);
        assert_eq!(q.qlen(), 0);
        assert_eq!(q.backlog(), 0);
        // Buckets full again: a fresh burst leaves at once.
        q.enqueue(100, 6).unwrap();
        assert_eq!(q.dequeue(0).pkt, Some(6));
    }
}
