// SPDX-License-Identifier: GPL-2.0-only
// Copyright (c) 2011, Tom Herbert <therbert@google.com>
// Linux sources for portions of this file:
// - lib/dynamic_queue_limits.c (GPL-2.0-only)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.4-rc5/lib/dynamic_queue_limits.c
//   Original authors: Tom Herbert
// - include/linux/dynamic_queue_limits.h (GPL-2.0-only)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.4-rc5/include/linux/dynamic_queue_limits.h
//   Original authors: Tom Herbert
// Modified for NARF. Attribution updated 2026-12-04.

//! Dynamic byte queue limits — Linux `lib/dynamic_queue_limits.c` and
//! `include/linux/dynamic_queue_limits.h` (BQL).
//!
//! A [`Dql`] bounds the bytes a transmit ring holds to what the device
//! completes in one completion interval, so the excess waits in the qdisc
//! instead of the ring. The driver reports each frame it posts
//! ([`Dql::queued`], from `netdev_tx_sent_queue`) and each completion batch
//! ([`Dql::completed`], from `netdev_tx_completed_queue`); [`Dql::avail`]
//! below zero stops the queue for the stack (`__QUEUE_STATE_STACK_XOFF`).
//!
//! As in Linux the enqueue side (`num_queued`, `adj_limit`,
//! `last_obj_cnt`, the stall history) is written by the sender alone and
//! the completion side by the completion alone; here the enqueue fields are
//! atomics and the completion fields sit behind one lock taken once per
//! completion batch. Time is in jiffies (`narf_time::timer::jiffies`,
//! `HZ` = 1000).

use core::sync::atomic::{AtomicU32, AtomicU64, Ordering};

use narf_lib::sync::SharedRegistryLock;
use narf_scheduler::narf_time::timer::{jiffies, HZ};

/// `DQL_HIST_LEN`: stall history words.
pub const DQL_HIST_LEN: usize = 4;
const BITS_PER_LONG: u64 = 64;
/// `DQL_MAX_OBJECT`: the largest single `queued` count.
pub const DQL_MAX_OBJECT: u32 = u32::MAX / 16;
/// `DQL_MAX_LIMIT`.
pub const DQL_MAX_LIMIT: u32 = (u32::MAX / 2) - DQL_MAX_OBJECT;

/// `POSDIFF(A, B)`.
fn posdiff(a: u32, b: u32) -> u32 {
    if (a.wrapping_sub(b) as i32) > 0 {
        a.wrapping_sub(b)
    } else {
        0
    }
}

/// `AFTER_EQ(A, B)`.
fn after_eq(a: u32, b: u32) -> bool {
    (a.wrapping_sub(b) as i32) >= 0
}

/// `time_after_eq(a, b)` on jiffies.
fn time_after_eq(a: u64, b: u64) -> bool {
    (a.wrapping_sub(b) as i64) >= 0
}

/// `time_before(a, b)`.
fn time_before(a: u64, b: u64) -> bool {
    (a.wrapping_sub(b) as i64) < 0
}

/// `time_before_eq(a, b)`.
fn time_before_eq(a: u64, b: u64) -> bool {
    (a.wrapping_sub(b) as i64) <= 0
}

/// `time_after(a, b)`.
fn time_after(a: u64, b: u64) -> bool {
    (b.wrapping_sub(a) as i64) < 0
}

/// The completion side of `struct dql`.
#[derive(Debug)]
struct Completion {
    limit: u32,
    num_completed: u32,
    prev_ovlimit: u32,
    prev_num_queued: u32,
    prev_last_obj_cnt: u32,
    lowest_slack: u32,
    slack_start_time: u64,
    max_limit: u32,
    min_limit: u32,
    slack_hold_time: u32,
    stall_max: u32,
    last_reap: u64,
    stall_cnt: u64,
}

/// `struct dql`.
#[derive(Debug)]
pub struct Dql {
    num_queued: AtomicU32,
    adj_limit: AtomicU32,
    last_obj_cnt: AtomicU32,
    /// `stall_thrs` in jiffies; 0 disables stall detection.
    stall_thrs: AtomicU32,
    history_head: AtomicU64,
    history: [AtomicU64; DQL_HIST_LEN],
    c: SharedRegistryLock<Completion>,
}

/// What `byte_queue_limits/` shows.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DqlSnapshot {
    pub limit: u32,
    pub limit_max: u32,
    pub limit_min: u32,
    /// `slack_hold_time` in jiffies.
    pub hold_time: u32,
    /// `num_queued - num_completed`.
    pub inflight: u32,
    /// `stall_thrs` in jiffies.
    pub stall_thrs: u32,
    pub stall_cnt: u64,
    pub stall_max: u32,
}

impl Default for Dql {
    fn default() -> Self {
        Self::new(HZ as u32)
    }
}

impl Dql {
    /// `dql_init(dql, hold_time)`: no lower bound, `DQL_MAX_LIMIT` above,
    /// stall detection off, then `dql_reset`. `netdev_init_one_queue` uses
    /// `HZ`.
    pub fn new(hold_time: u32) -> Self {
        let dql = Self {
            num_queued: AtomicU32::new(0),
            adj_limit: AtomicU32::new(0),
            last_obj_cnt: AtomicU32::new(0),
            stall_thrs: AtomicU32::new(0),
            history_head: AtomicU64::new(0),
            history: [const { AtomicU64::new(0) }; DQL_HIST_LEN],
            c: SharedRegistryLock::new(Completion {
                limit: 0,
                num_completed: 0,
                prev_ovlimit: 0,
                prev_num_queued: 0,
                prev_last_obj_cnt: 0,
                lowest_slack: u32::MAX,
                slack_start_time: 0,
                max_limit: DQL_MAX_LIMIT,
                min_limit: 0,
                slack_hold_time: hold_time,
                stall_max: 0,
                last_reap: 0,
                stall_cnt: 0,
            }),
        };
        dql.reset();
        dql
    }

    /// `dql_reset`: every dynamic value back to its start; the limit to
    /// `min_limit`.
    pub fn reset(&self) {
        let now = jiffies();
        let mut c = self.c.lock();
        c.limit = c.min_limit;
        self.num_queued.store(0, Ordering::SeqCst);
        c.num_completed = 0;
        self.last_obj_cnt.store(0, Ordering::SeqCst);
        c.prev_num_queued = 0;
        c.prev_last_obj_cnt = 0;
        c.prev_ovlimit = 0;
        c.lowest_slack = u32::MAX;
        c.slack_start_time = now;
        c.last_reap = now;
        self.history_head
            .store(now / BITS_PER_LONG, Ordering::SeqCst);
        for h in &self.history {
            h.store(0, Ordering::SeqCst);
        }
        // `adj_limit` is left as it was, as Linux's `dql_reset` leaves it:
        // after a reset the queue takes frames freely until the first
        // completion recomputes it.
    }

    /// `dql_queue_stall`: mark the jiffy this frame was queued in the
    /// history ring.
    fn queue_stall(&self) {
        let now = jiffies();
        let now_hi = now / BITS_PER_LONG;
        let head = self.history_head.load(Ordering::SeqCst);
        if now_hi != head {
            // About to reuse slots, clear them.
            for i in 0..DQL_HIST_LEN as u64 {
                if now_hi.wrapping_mul(BITS_PER_LONG)
                    == head.wrapping_add(i).wrapping_mul(BITS_PER_LONG)
                {
                    break;
                }
                let slot = (head.wrapping_add(i + 1) % DQL_HIST_LEN as u64) as usize;
                self.history[slot].store(0, Ordering::SeqCst);
            }
            self.history_head.store(now_hi, Ordering::SeqCst);
        }
        let slot = (now_hi % DQL_HIST_LEN as u64) as usize;
        let bit = 1u64 << (now % BITS_PER_LONG);
        let map = self.history[slot].load(Ordering::SeqCst);
        if map & bit == 0 {
            self.history[slot].store(map | bit, Ordering::SeqCst);
        }
    }

    /// `dql_queued`: `count` more bytes are in the ring. A count above
    /// `DQL_MAX_OBJECT` is ignored (`WARN_ON_ONCE`).
    pub fn queued(&self, count: u32) {
        if count > DQL_MAX_OBJECT {
            return;
        }
        self.last_obj_cnt.store(count, Ordering::SeqCst);
        self.num_queued.fetch_add(count, Ordering::SeqCst);
        if self.stall_thrs.load(Ordering::SeqCst) != 0 {
            self.queue_stall();
        }
    }

    /// `dql_avail`: bytes the ring may still take (negative: over the
    /// limit).
    pub fn avail(&self) -> i32 {
        self.adj_limit
            .load(Ordering::SeqCst)
            .wrapping_sub(self.num_queued.load(Ordering::SeqCst)) as i32
    }

    /// `dql_completed`: `count` bytes completed; the limit is raised when
    /// the queue starved and lowered by the slack seen over
    /// `slack_hold_time`. Linux `BUG_ON`s a count above what is in flight;
    /// it is clamped here.
    pub fn completed(&self, count: u32) {
        let num_queued = self.num_queued.load(Ordering::SeqCst);
        let stall_thrs = self.stall_thrs.load(Ordering::SeqCst);
        let now = jiffies();
        let mut c = self.c.lock();
        let count = count.min(num_queued.wrapping_sub(c.num_completed));
        let completed = c.num_completed.wrapping_add(count);
        let mut limit = c.limit;
        let mut ovlimit = posdiff(num_queued.wrapping_sub(c.num_completed), limit);
        let inprogress = num_queued.wrapping_sub(completed);
        let prev_inprogress = c.prev_num_queued.wrapping_sub(c.num_completed);
        let all_prev_completed = after_eq(completed, c.prev_num_queued);

        if (ovlimit != 0 && inprogress == 0) || (c.prev_ovlimit != 0 && all_prev_completed) {
            // Starved: raise the limit by what was both sent and completed
            // in the last interval, plus any previous over-limit.
            limit = limit
                .wrapping_add(posdiff(completed, c.prev_num_queued))
                .wrapping_add(c.prev_ovlimit);
            c.slack_start_time = now;
            c.lowest_slack = u32::MAX;
        } else if inprogress != 0 && prev_inprogress != 0 && !all_prev_completed {
            // Busy the whole interval: lower the limit by the least slack
            // seen over the hold time.
            let mut slack = posdiff(
                limit.wrapping_add(c.prev_ovlimit),
                completed.wrapping_sub(c.num_completed).wrapping_mul(2),
            );
            let slack_last_objs = if c.prev_ovlimit != 0 {
                posdiff(c.prev_last_obj_cnt, c.prev_ovlimit)
            } else {
                0
            };
            slack = slack.max(slack_last_objs);
            if slack < c.lowest_slack {
                c.lowest_slack = slack;
            }
            if time_after(
                now,
                c.slack_start_time
                    .wrapping_add(u64::from(c.slack_hold_time)),
            ) {
                limit = posdiff(limit, c.lowest_slack);
                c.slack_start_time = now;
                c.lowest_slack = u32::MAX;
            }
        }

        // Enforce bounds on limit.
        limit = limit.clamp(c.min_limit, c.max_limit.max(c.min_limit));
        if limit != c.limit {
            c.limit = limit;
            ovlimit = 0;
        }
        self.adj_limit
            .store(limit.wrapping_add(completed), Ordering::SeqCst);
        c.prev_ovlimit = ovlimit;
        c.prev_last_obj_cnt = self.last_obj_cnt.load(Ordering::SeqCst);
        c.num_completed = completed;
        c.prev_num_queued = num_queued;

        self.check_stall(&mut c, stall_thrs, now);
    }

    /// `dql_check_stall`: a period of at least `stall_thrs` jiffies without
    /// a completion, in the first half of which something was queued,
    /// counts a stall (`stall_cnt`, `stall_max`).
    fn check_stall(&self, c: &mut Completion, stall_thrs: u32, now: u64) {
        if stall_thrs == 0 {
            return;
        }
        let thrs = u64::from(stall_thrs);
        if time_after_eq(now, c.last_reap.wrapping_add(thrs)) {
            'again: loop {
                let hist_head = self.history_head.load(Ordering::SeqCst);
                // The oldest sample in the ring.
                let mut start = hist_head
                    .wrapping_sub(DQL_HIST_LEN as u64)
                    .wrapping_add(1)
                    .wrapping_mul(BITS_PER_LONG);
                // Continue from the last reap time.
                if time_before(start, c.last_reap.wrapping_add(1)) {
                    start = c.last_reap.wrapping_add(1);
                }
                // The newest sample a completion should have been seen for.
                let mut end = hist_head
                    .wrapping_mul(BITS_PER_LONG)
                    .wrapping_add(BITS_PER_LONG - 1);
                if time_before(now, end.wrapping_add(thrs / 2)) {
                    end = now.wrapping_sub(thrs / 2);
                }
                let mut t = start;
                let mut found = false;
                while time_before_eq(t, end) {
                    let word = (t / BITS_PER_LONG % DQL_HIST_LEN as u64) as usize;
                    if self.history[word].load(Ordering::SeqCst) & (1u64 << (t % BITS_PER_LONG))
                        != 0
                    {
                        found = true;
                        break;
                    }
                    t = t.wrapping_add(1);
                }
                if !found {
                    break 'again;
                }
                if hist_head != self.history_head.load(Ordering::SeqCst) {
                    continue 'again;
                }
                c.stall_cnt += 1;
                // `max_t(unsigned short, ...)`: both sides as `u16`.
                c.stall_max = u32::from((c.stall_max as u16).max(now.wrapping_sub(t) as u16));
                break 'again;
            }
        }
        c.last_reap = now;
    }

    /// The `byte_queue_limits/` values.
    pub fn snapshot(&self) -> DqlSnapshot {
        let c = self.c.lock();
        DqlSnapshot {
            limit: c.limit,
            limit_max: c.max_limit,
            limit_min: c.min_limit,
            hold_time: c.slack_hold_time,
            inflight: self
                .num_queued
                .load(Ordering::SeqCst)
                .wrapping_sub(c.num_completed),
            stall_thrs: self.stall_thrs.load(Ordering::SeqCst),
            stall_cnt: c.stall_cnt,
            stall_max: c.stall_max,
        }
    }

    /// `bql_set_limit`: the current limit (the completion recomputes it
    /// within `[limit_min, limit_max]`).
    pub fn set_limit(&self, v: u32) {
        self.c.lock().limit = v;
    }
    /// `bql_set_limit_max`.
    pub fn set_limit_max(&self, v: u32) {
        self.c.lock().max_limit = v;
    }
    /// `bql_set_limit_min`.
    pub fn set_limit_min(&self, v: u32) {
        self.c.lock().min_limit = v;
    }
    /// `bql_set_hold_time`, in jiffies.
    pub fn set_hold_time(&self, jiffies: u32) {
        self.c.lock().slack_hold_time = jiffies;
    }
    /// `bql_set_stall_thrs`, in jiffies: turning detection on restarts its
    /// reap clock.
    pub fn set_stall_thrs(&self, jiffies_thrs: u32) {
        if self.stall_thrs.load(Ordering::SeqCst) == 0 && jiffies_thrs != 0 {
            self.c.lock().last_reap = jiffies();
        }
        self.stall_thrs.store(jiffies_thrs, Ordering::SeqCst);
    }
    /// `bql_set_stall_max`: any write clears it.
    pub fn clear_stall_max(&self) {
        self.c.lock().stall_max = 0;
    }
}

/// `bql_set`: `max` or a decimal no larger than `DQL_MAX_LIMIT`; the errno
/// otherwise (`kstrtouint`'s `-EINVAL` / `-ERANGE`, positive here).
pub fn bql_parse(text: &str) -> Result<u32, i32> {
    let t = text.strip_suffix('\n').unwrap_or(text);
    if t == "max" {
        return Ok(DQL_MAX_LIMIT);
    }
    let v = kstrtouint(text)?;
    if v > DQL_MAX_LIMIT {
        return Err(22);
    }
    Ok(v)
}

/// `kstrtouint(buf, 10, &v)`: digits with an optional leading `+` and one
/// trailing newline; `-EINVAL` (22) for anything else, `-ERANGE` (34) past
/// `u32::MAX`.
pub fn kstrtouint(text: &str) -> Result<u32, i32> {
    let t = text.strip_suffix('\n').unwrap_or(text);
    let t = t.strip_prefix('+').unwrap_or(t);
    if t.is_empty() || !t.bytes().all(|b| b.is_ascii_digit()) {
        return Err(22);
    }
    let mut v: u64 = 0;
    for b in t.bytes() {
        v = v * 10 + u64::from(b - b'0');
        if v > u64::from(u32::MAX) {
            return Err(34);
        }
    }
    Ok(v as u32)
}

#[cfg(any(test, feature = "kernel-test"))]
mod tests {
    //! Expected values from Linux's `lib/dynamic_queue_limits.c` compiled
    //! with gcc and driven through the same sequence (`dql_init(dql, HZ)`
    //! on a zeroed struct, as `netdev_init_one_queue` does).
    use super::*;
    use narf_kernel_test::{kernel_test_in, kt_assert_eq, TestResult};

    fn state(d: &Dql) -> (u32, i32, u32) {
        let s = d.snapshot();
        (s.limit, d.avail(), s.inflight)
    }

    /// The limit starts at 0 (one frame in flight), and each starved
    /// completion raises it by what was sent and completed in the interval
    /// plus the previous over-limit; `limit_max` / `limit_min` bound it.
    /// `dql_reset` keeps `adj_limit`, so a reset queue runs free until the
    /// first completion.
    fn bql_dql_follows_linux_sequence() -> TestResult {
        let d = Dql::new(HZ as u32);
        kt_assert_eq!(state(&d), (0, 0, 0), "init");
        d.queued(1514);
        kt_assert_eq!(state(&d), (0, -1514, 1514), "q1514");
        d.completed(1514);
        kt_assert_eq!(state(&d), (1514, 1514, 0), "c1514");
        d.queued(1514);
        d.queued(1514);
        kt_assert_eq!(state(&d), (1514, -1514, 3028), "q2x1514");
        d.completed(3028);
        kt_assert_eq!(state(&d), (4542, 4542, 0), "c3028");
        for _ in 0..4 {
            d.queued(9000);
        }
        kt_assert_eq!(state(&d), (4542, -31458, 36000), "q4x9000");
        d.completed(9000);
        kt_assert_eq!(state(&d), (4542, -22458, 27000), "c9000");
        d.completed(27000);
        kt_assert_eq!(state(&d), (36000, 36000, 0), "c27000");
        d.set_limit_max(5000);
        d.queued(60000);
        d.completed(60000);
        kt_assert_eq!(state(&d), (5000, 5000, 0), "max5000");
        d.set_limit_min(7000);
        d.set_limit_max(DQL_MAX_LIMIT);
        d.queued(100);
        d.completed(100);
        kt_assert_eq!(state(&d), (7000, 7000, 0), "min7000");
        d.reset();
        kt_assert_eq!(state(&d), (7000, 107642, 0), "reset");
        d.queued(64);
        kt_assert_eq!(state(&d), (7000, 107578, 64), "q64");
        // A count above `DQL_MAX_OBJECT` is ignored (`WARN_ON_ONCE`).
        d.queued(DQL_MAX_OBJECT + 1);
        kt_assert_eq!(state(&d), (7000, 107578, 64));
        TestResult::Pass
    }
    kernel_test_in!("net/txq/bql", bql_dql_follows_linux_sequence);

    /// `bql_set`: `max` is `DQL_MAX_LIMIT`; decimals up to it; anything
    /// else `-EINVAL` (`kstrtouint`'s `-ERANGE` past `UINT_MAX`).
    fn bql_set_parses_like_linux() -> TestResult {
        kt_assert_eq!(bql_parse("max"), Ok(DQL_MAX_LIMIT));
        kt_assert_eq!(bql_parse("max\n"), Ok(DQL_MAX_LIMIT));
        kt_assert_eq!(bql_parse("12345\n"), Ok(12345));
        kt_assert_eq!(bql_parse("+7"), Ok(7));
        kt_assert_eq!(DQL_MAX_LIMIT, 1_879_048_192);
        kt_assert_eq!(bql_parse("1879048193"), Err(22));
        kt_assert_eq!(bql_parse("4294967296"), Err(34));
        kt_assert_eq!(bql_parse("-1"), Err(22));
        kt_assert_eq!(bql_parse(""), Err(22));
        kt_assert_eq!(bql_parse("12 "), Err(22));
        let d = Dql::new(HZ as u32);
        kt_assert_eq!(d.snapshot().hold_time, 1000);
        kt_assert_eq!(d.snapshot().limit_max, DQL_MAX_LIMIT);
        TestResult::Pass
    }
    kernel_test_in!("net/txq/bql", bql_set_parses_like_linux);
}
