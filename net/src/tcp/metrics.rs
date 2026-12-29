// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Related Linux source: net/ipv4/tcp_metrics.c of v7.4.
// Linux kernel credits: see LICENSES.md.

//! What the connections between two addresses found out about the path, for the next
//! ones (`tcp_metrics_hash`).
//!
//! Only a connection that was open says something, when it ends. The table has a fixed
//! number of chains, and a chain a few entries: a new one takes the place of the oldest
//! then. An entry holds for an hour, after which the metrics of the route are in it
//! again. `ip tcp_metrics` shows and deletes entries ([`super::metrics_genl`]).

use core::net::{IpAddr, SocketAddr};

use narf_lib::sync::IrqSafeSpinLock;
use narf_lib::sysctl::tcp::INITIAL;
use narf_lib::tcb_arena::TcbVec;
use narf_scheduler::narf_time;

use crate::ip_output::{siphash24, OnceKey};
use crate::route::metrics::{Metric, Metrics};
use crate::route::RouteBy;

use super::congestion::MAX_SND_CWND;
use super::core::Tcb;
use super::recovery::{CaState, INFINITE_SSTHRESH};

/// The values of an entry (`enum tcp_metric_index`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(usize)]
pub(super) enum Value {
    /// The round trip in eighths of a microsecond.
    Rtt = 0,
    /// Its variation in quarters of a microsecond.
    RttVar = 1,
    /// The windows are in segments.
    SsThresh = 2,
    Cwnd = 3,
    Reordering = 4,
}

const VALUES: usize = Value::Reordering as usize + 1;

/// Each with what a route has for it, and the factor that makes one the other
/// (`tcpm_suck_dst`).
const OF_ROUTE: [(Metric, u32); VALUES] = [
    (Metric::Rtt, 1000),
    (Metric::RttVar, 1000),
    (Metric::SsThresh, 1),
    (Metric::Cwnd, 1),
    (Metric::Reordering, 1),
];

/// `TCP_METRICS_TIMEOUT`.
const TIMEOUT_NS: u64 = 3600 * 1_000_000_000;
/// `TCP_METRICS_RECLAIM_DEPTH`: with more entries than this in a chain the oldest goes.
const RECLAIM_DEPTH: usize = 5;

/// The two ends of the connections that an entry is about.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Ends {
    pub(super) net_ns_id: u64,
    pub(super) source: IpAddr,
    pub(super) destination: IpAddr,
}

impl Ends {
    fn of(t: &Tcb) -> Self {
        let (source, destination) = if t.is_ipv6 {
            (t.local_addr6.into(), t.remote_addr6.into())
        } else {
            (t.local_addr.into(), t.remote_addr.into())
        };
        Self {
            net_ns_id: t.net_ns_id,
            source,
            destination,
        }
    }
}

/// An entry (`struct tcp_metrics_block`).
#[derive(Clone, Copy, Debug)]
pub(super) struct Block {
    pub(super) ends: Ends,
    /// When a connection last said something, or the route did.
    stamp_ns: u64,
    /// A bit for each value that stays as the route has it.
    lock: u8,
    values: [u32; VALUES],
}

/// What a connection says when it ends.
#[derive(Clone, Copy, Debug)]
struct Learned {
    /// `srtt_us` and `mdev_us`.
    srtt: u32,
    mdev: u32,
    cwnd: u32,
    /// [`INFINITE_SSTHRESH`] while the first slow start lasts.
    ssthresh: u32,
    /// TCP_CA_Open.
    open: bool,
    reordering: u32,
    /// Whether that is what `net.ipv4.tcp_reordering` says.
    usual_reordering: bool,
    /// `tcp_no_ssthresh_metrics_save` is 0.
    keeps_ssthresh: bool,
}

impl Block {
    fn new(ends: Ends, route: &Metrics) -> Self {
        let mut block = Self {
            ends,
            stamp_ns: 0,
            lock: 0,
            values: [0; VALUES],
        };
        block.take_route(route);
        block
    }

    /// `tcpm_suck_dst`.
    fn take_route(&mut self, route: &Metrics) {
        self.stamp_ns = narf_time::monotonic_ns();
        self.lock = 0;
        for (at, (metric, factor)) in OF_ROUTE.into_iter().enumerate() {
            self.lock |= u8::from(route.is_locked(metric)) << at;
            self.values[at] = route.get(metric).wrapping_mul(factor);
        }
    }

    /// `tcp_metric_get`: 0 is none.
    pub(super) fn get(&self, value: Value) -> u32 {
        self.values[value as usize]
    }

    /// The most segments that the congestion window may have, if the route says so for good.
    fn cwnd_clamp(&self) -> Option<u32> {
        let most = self.get(Value::Cwnd);
        (self.is_locked(Value::Cwnd) && most != 0).then(|| most.min(MAX_SND_CWND))
    }

    /// `tcp_metric_locked`.
    fn is_locked(&self, value: Value) -> bool {
        self.lock & (1 << value as usize) != 0
    }

    /// Give `value` what `change` makes of it, unless it is locked.
    fn change(&mut self, value: Value, change: impl FnOnce(u32) -> u32) {
        if !self.is_locked(value) {
            let held = &mut self.values[value as usize];
            *held = change(*held);
        }
    }

    /// How long ago [`Self::stamp_ns`] was.
    pub(super) fn age_ns(&self) -> u64 {
        narf_time::monotonic_ns().saturating_sub(self.stamp_ns)
    }

    /// `tcp_update_metrics` for a connection that measured its round trip.
    fn learn(&mut self, of: &Learned) {
        // "If newly calculated rtt larger than stored one, store new one. Otherwise,
        // use EWMA. Remember, rtt overestimation is always better than
        // underestimation."
        let mut shorter = i64::from(self.get(Value::Rtt)) - i64::from(of.srtt);
        self.change(Value::Rtt, |held| match shorter {
            ..=0 => of.srtt,
            by => held - (by >> 3) as u32,
        });
        shorter = (shorter.abs() >> 1).max(i64::from(of.mdev));
        self.change(Value::RttVar, |held| match i64::from(held) - shorter {
            ..=0 => shorter as u32,
            by => held - (by >> 2) as u32,
        });
        let (cwnd, ssthresh) = (of.cwnd, of.ssthresh);
        let mut keep_ssthresh = |change: &dyn Fn(u32) -> u32| {
            if of.keeps_ssthresh {
                self.change(Value::SsThresh, change);
            }
        };
        if ssthresh == INFINITE_SSTHRESH {
            // "Slow start still did not finish."
            keep_ssthresh(&|held| match held {
                0 => 0,
                held => held.max(cwnd >> 1),
            });
            self.change(Value::Cwnd, |held| held.max(cwnd));
        } else if cwnd >= ssthresh && of.open {
            // "Cong. avoidance phase, cwnd is reliable."
            keep_ssthresh(&|_| ssthresh.max(cwnd >> 1));
            self.change(Value::Cwnd, |held| held.wrapping_add(cwnd) >> 1);
        } else {
            // "Else slow start did not finish, cwnd is non-sense, ssthresh may be also
            // invalid."
            keep_ssthresh(&|held| match held {
                0 => 0,
                held => held.max(ssthresh),
            });
            self.change(Value::Cwnd, |held| held.wrapping_add(ssthresh) >> 1);
            if !of.usual_reordering {
                self.change(Value::Reordering, |held| held.max(of.reordering));
            }
        }
        self.stamp_ns = narf_time::monotonic_ns();
    }
}

/// The entries that one hash leads to.
type Chain = TcbVec<Block>;

/// The table in as many parts as there are locks. Each gets its chains with its first
/// entry.
const PARTS: usize = 64;
static TABLE: [IrqSafeSpinLock<TcbVec<Chain>>; PARTS] =
    [const { IrqSafeSpinLock::new(TcbVec::new()) }; PARTS];
static KEY: OnceKey = OnceKey::new();

/// `tcp_net_metrics_init`: 16384 chains on a machine with 512 MiB or more, else 8192.
fn chains_of_a_part() -> usize {
    // A bucket of the table of connections is for 32 pages.
    let large = INITIAL.ehash_entries.unsigned() >= 128 * 1024 / 32;
    (if large { 16_384 } else { 8192 }) / PARTS
}

fn hash(ends: &Ends) -> usize {
    let bits = match ends.destination {
        IpAddr::V4(addr) => u128::from(addr.to_bits()),
        IpAddr::V6(addr) => addr.to_bits(),
    };
    let words = [bits as u64, (bits >> 64) as u64, ends.net_ns_id];
    siphash24(&KEY.get(), &words) as usize
}

/// `f` of the entry for `ends`, which is made if there is none and `create` says so.
/// `route` tells the metrics of the route, for an entry that is new or too old
/// (`tcp_get_metrics`, `tcpm_new`, `tcpm_check_stamp`).
fn with<R>(
    ends: &Ends,
    route: &dyn Fn() -> Metrics,
    create: bool,
    f: impl FnOnce(&mut Block) -> R,
) -> Option<R> {
    let hash = hash(ends);
    let mut part = TABLE[hash % PARTS].lock();
    if part.is_empty() {
        if !create {
            return None;
        }
        part.resize_with(chains_of_a_part(), Chain::new);
    }
    let count = part.len();
    let chain = &mut part[hash / PARTS % count];
    let at = match chain.iter().position(|block| block.ends == *ends) {
        Some(at) => {
            if chain[at].age_ns() > TIMEOUT_NS {
                chain[at].take_route(&route());
            }
            at
        }
        None if !create => return None,
        None => {
            let new = Block::new(*ends, &route());
            if chain.len() > RECLAIM_DEPTH {
                let blocks = chain.iter().enumerate();
                let (oldest, _) = blocks.min_by_key(|(_, block)| block.stamp_ns)?;
                chain[oldest] = new;
                oldest
            } else {
                chain.push(new);
                chain.len() - 1
            }
        }
    };
    Some(f(&mut chain[at]))
}

/// `bytes` of a window in segments.
fn segments(t: &Tcb, bytes: u32) -> u32 {
    bytes / t.cong.mss.max(1)
}

/// `tcp_update_metrics`: the open connection `t` ends.
pub(super) fn update(t: &Tcb) {
    if t.ctl.no_metrics_save.is_on() {
        return;
    }
    let microseconds = |ns: u64| (ns / 1000).min(u64::from(u32::MAX)) as u32;
    let srtt = microseconds(t.rtt.srtt_ns.saturating_mul(8));
    // "This session failed to estimate rtt. Why? Probably, no packets returned in
    // time. Reset our results."
    let backed_off = t.rtt.backoff_count != 0 || t.loss.probe_backoff != 0;
    let measured = !backed_off && srtt != 0;
    let learned = Learned {
        srtt,
        mdev: microseconds(t.rtt.mdev_ns),
        cwnd: segments(t, t.cong.cwnd),
        ssthresh: match t.cong.ssthresh {
            INFINITE_SSTHRESH => INFINITE_SSTHRESH,
            bytes => segments(t, bytes),
        },
        open: t.loss.ca_state == CaState::Open,
        reordering: t.rack.reordering,
        usual_reordering: t.rack.reordering == t.ctl.reordering.unsigned(),
        keeps_ssthresh: !t.ctl.no_ssthresh_metrics_save.is_on(),
    };
    with(&Ends::of(t), &|| t.dst.get(), measured, |block| {
        if measured {
            block.learn(&learned);
        } else {
            block.change(Value::Rtt, |_| 0);
        }
    });
}

/// `tcp_init_metrics`: what is known of the path is where the connection `t`, which is
/// open now, begins. Its first timeout goes by the round trip that is known if that is
/// longer than the one of the handshake, and is 3 s if there is neither.
pub(super) fn init(t: &mut Tcb) {
    let ends = Ends::of(t);
    let known = with(&ends, &|| t.dst.get(), false, |block| *block);
    let mut rtt = 0;
    if let Some(known) = known {
        let mss = t.cong.mss;
        if let Some(most) = known.cwnd_clamp() {
            t.cong.cwnd_clamp = most;
        }
        if known.get(Value::SsThresh) != 0 && !t.ctl.no_ssthresh_metrics_save.is_on() {
            let ssthresh = known.get(Value::SsThresh).min(t.cong.cwnd_clamp);
            t.cong.ssthresh = ssthresh.saturating_mul(mss);
        }
        if known.get(Value::Reordering) != 0 {
            t.rack.reordering = known.get(Value::Reordering);
        }
        // Eighths of a microsecond.
        rtt = u64::from(known.get(Value::Rtt)) * 125;
    }
    if rtt > t.rtt.srtt_ns {
        let more = (2 * rtt).max(t.rtt.rto_min_ns);
        t.rtt.rto_ns = (rtt + more).min(t.rtt.rto_max_ns);
    } else {
        t.rtt.syn_fallback();
    }
}

/// Whether the round trip between `ends` is known.
fn is_proven(ends: &Ends, route: &dyn Fn() -> Metrics) -> bool {
    with(ends, route, false, |block| block.get(Value::Rtt) != 0).unwrap_or(false)
}

/// `tcp_peer_is_proven`: a connection from `here` to `peer` was open in the last hour.
/// `by`, `oif` and `hash` are for the route to the peer ([`super::dst::between`]).
pub(super) fn peer_is_proven(
    net_ns_id: u64,
    by: RouteBy,
    oif: u32,
    here: SocketAddr,
    peer: SocketAddr,
    hash: u32,
) -> bool {
    let ends = Ends {
        net_ns_id,
        source: here.ip(),
        destination: peer.ip(),
    };
    let route = || super::dst::between(net_ns_id, by, oif, here, peer, hash);
    is_proven(&ends, &route)
}

/// `tcp_metrics_nl_dump`: `f` for each entry of the namespace from `place` on, until it
/// says `false`. `place` is that entry then.
pub(super) fn walk(net_ns_id: u64, place: &mut [u64], mut f: impl FnMut(&Block) -> bool) {
    let (mut first, mut skipped) = (place[0] as usize, place[1] as usize);
    while first / PARTS < chains_of_a_part() {
        let (part, row) = (first % PARTS, first / PARTS);
        // Copied, so that the lock is not held while a message is made.
        let chain = TABLE[part].lock().get(row).cloned().unwrap_or_default();
        for (at, block) in chain.iter().enumerate().skip(skipped) {
            if block.ends.net_ns_id == net_ns_id && !f(block) {
                (place[0], place[1]) = (first as u64, at as u64);
                return;
            }
        }
        (first, skipped) = (first + 1, 0);
    }
    (place[0], place[1]) = (first as u64, 0);
}

/// Whether `block` is about `destination` in the namespace, and about `source` if that
/// is given.
fn is_about(block: &Block, net_ns_id: u64, destination: IpAddr, source: Option<IpAddr>) -> bool {
    block.ends.net_ns_id == net_ns_id
        && block.ends.destination == destination
        && source.is_none_or(|source| block.ends.source == source)
}

/// The chain of all entries about `destination`.
fn chain_of<R>(net_ns_id: u64, destination: IpAddr, f: impl FnOnce(&mut Chain) -> R) -> Option<R> {
    let hash = hash(&Ends {
        net_ns_id,
        source: destination,
        destination,
    });
    let mut part = TABLE[hash % PARTS].lock();
    let count = part.len();
    (count != 0).then(|| f(&mut part[hash / PARTS % count]))
}

/// The first entry about `destination` ([`is_about`]).
pub(super) fn find(net_ns_id: u64, destination: IpAddr, source: Option<IpAddr>) -> Option<Block> {
    chain_of(net_ns_id, destination, |chain| {
        let mut blocks = chain.iter();
        blocks
            .find(|block| is_about(block, net_ns_id, destination, source))
            .copied()
    })?
}

/// Delete the entries about `destination` ([`is_about`]); whether there were any.
pub(super) fn delete(net_ns_id: u64, destination: IpAddr, source: Option<IpAddr>) -> bool {
    chain_of(net_ns_id, destination, |chain| {
        let before = chain.len();
        chain.retain(|block| !is_about(block, net_ns_id, destination, source));
        chain.len() != before
    })
    .unwrap_or(false)
}

/// `tcp_metrics_flush_all`: delete the entries of a namespace, which may be gone.
pub(crate) fn flush(net_ns_id: u64) {
    for part in &TABLE {
        for chain in part.lock().iter_mut() {
            if !chain.is_empty() {
                chain.retain(|block| block.ends.net_ns_id != net_ns_id);
            }
        }
    }
}

/// Delete every entry.
pub(super) fn __reset_for_test() {
    for part in &TABLE {
        part.lock().clear();
    }
}

/// A connection with a round trip of 1.5 ms and a window of 20 segments ended.
#[cfg(any(test, feature = "kernel-test"))]
pub(crate) fn __remember(net_ns_id: u64, source: IpAddr, destination: IpAddr) {
    let ends = Ends {
        net_ns_id,
        source,
        destination,
    };
    let learned = Learned {
        srtt: 12_000,
        mdev: 1600,
        cwnd: 20,
        ssthresh: INFINITE_SSTHRESH,
        open: true,
        reordering: 3,
        usual_reordering: true,
        keeps_ssthresh: false,
    };
    with(&ends, &Metrics::default, true, |block| {
        block.learn(&learned)
    });
}

#[cfg(any(test, feature = "kernel-test"))]
mod tests {
    use core::net::Ipv4Addr;

    use narf_kernel_test::{kernel_test_in, kt_assert, kt_assert_eq, TestResult};

    use super::*;

    /// Not a namespace any test creates.
    const NET: u64 = u64::MAX - 11;

    fn ends(host: u32) -> Ends {
        Ends {
            net_ns_id: NET,
            source: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
            destination: IpAddr::V4(Ipv4Addr::from_bits(0x0a01_0000 + host)),
        }
    }

    fn block(values: [u32; VALUES]) -> Block {
        Block {
            values,
            ..Block::new(ends(1), &Metrics::default())
        }
    }

    const LEARNED: Learned = Learned {
        srtt: 8000,
        mdev: 400,
        cwnd: 20,
        ssthresh: INFINITE_SSTHRESH,
        open: true,
        reordering: 3,
        usual_reordering: true,
        keeps_ssthresh: true,
    };

    /// `tcp_update_metrics`: a longer round trip counts at once, a shorter one by an
    /// eighth; the windows by where the connection was when it ended.
    fn an_entry_learns_from_a_connection() -> TestResult {
        let after = |before: [u32; VALUES], learned: Learned| {
            let mut block = block(before);
            block.learn(&learned);
            block.values
        };
        // The first connection to a peer.
        kt_assert_eq!(after([0; 5], LEARNED), [8000, 4000, 0, 20, 0]);
        // A longer one before, and a variation that is less than half the difference.
        kt_assert_eq!(
            after([16_000, 1000, 5, 30, 0], LEARNED),
            [15_000, 4000, 10, 30, 0]
        );
        // The variation goes down by a quarter of what it is too large.
        kt_assert_eq!(after([8000, 2000, 0, 0, 0], LEARNED)[1], 1600);
        // Congestion avoidance.
        let avoiding = Learned {
            ssthresh: 12,
            ..LEARNED
        };
        kt_assert_eq!(after([8000, 400, 5, 40, 0], avoiding)[2..], [12, 30, 0][..]);
        // Slow start again after a loss, with more reordering than usual.
        let recovering = Learned {
            cwnd: 4,
            ssthresh: 12,
            reordering: 9,
            usual_reordering: false,
            ..LEARNED
        };
        kt_assert_eq!(
            after([8000, 400, 5, 40, 0], recovering)[2..],
            [12, 26, 9][..]
        );
        kt_assert_eq!(after([8000, 400, 0, 40, 0], recovering)[2], 0);
        let forgets = Learned {
            keeps_ssthresh: false,
            ..avoiding
        };
        kt_assert_eq!(after([8000, 400, 5, 40, 0], forgets)[2], 5);
        TestResult::Pass
    }
    kernel_test_in!("net/tcp/metrics", an_entry_learns_from_a_connection);

    /// `tcpm_suck_dst`: an entry begins with the metrics of its route, and those that the
    /// route locks stay.
    fn locked_metrics_of_the_route_stay() -> TestResult {
        let mut route = Metrics::default();
        let locks = [Metric::Cwnd, Metric::Rtt].map(|metric| 1 << metric as u32);
        route.set(Metric::Lock, locks[0] | locks[1]);
        route.set(Metric::Cwnd, 7);
        route.set(Metric::Rtt, 80);
        route.set(Metric::SsThresh, 5);
        let mut block = Block::new(ends(1), &route);
        kt_assert_eq!(block.values, [80_000, 0, 5, 7, 0]);
        block.learn(&LEARNED);
        kt_assert_eq!(block.get(Value::Cwnd), 7);
        kt_assert_eq!(block.get(Value::Rtt), 80_000);
        kt_assert_eq!(block.get(Value::SsThresh), 10);
        // `tcp_init_metrics`: a window of 0 is no bound, and none is above
        // `TCP_MAX_SND_CWND`.
        let clamp = |cwnd: u32| {
            route.set(Metric::Cwnd, cwnd);
            Block::new(ends(1), &route).cwnd_clamp()
        };
        let clamps = [7, 0, u32::MAX].map(clamp);
        kt_assert_eq!(clamps, [Some(7), None, Some(1 << 20)]);
        TestResult::Pass
    }
    kernel_test_in!("net/tcp/metrics", locked_metrics_of_the_route_stay);

    /// `tcpm_new`: however many peers there were, a chain has six entries at most, and
    /// those that say something last stay.
    fn the_table_has_a_bound() -> TestResult {
        let none = Metrics::default;
        let chain = |ends: &Ends| hash(ends) % PARTS + hash(ends) / PARTS % 8 * PARTS;
        let wanted = chain(&ends(0));
        // Hosts that share an eighth of the smallest table's chains with the first.
        let hosts = (0..200_000).map(ends).filter(|e| chain(e) == wanted);
        let mut last = ends(0);
        for ends in hosts.take(200) {
            with(&ends, &none, true, |block| block.learn(&LEARNED));
            last = ends;
        }
        let longest = {
            let part = TABLE[hash(&last) % PARTS].lock();
            part.iter().map(|chain| chain.len()).max()
        };
        let known = is_proven(&last, &none);
        let stranger = is_proven(&ends(300_000), &none);
        flush(NET);
        let after = is_proven(&last, &none);
        kt_assert!(
            longest.is_some_and(|len| len <= RECLAIM_DEPTH + 1),
            "a chain grew past its bound"
        );
        kt_assert!(known, "the entry of the last peer was given away");
        kt_assert!(!stranger, "a peer without a connection is known");
        kt_assert!(!after, "a flushed entry is still there");
        TestResult::Pass
    }
    kernel_test_in!("net/tcp/metrics", the_table_has_a_bound);
}
