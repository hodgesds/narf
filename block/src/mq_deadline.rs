// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Related Linux source: block/mq-deadline.c, block/elevator.c (elv_merge),
// v6.8.
// Linux kernel credits: see LICENSES.md.

//! The mq-deadline I/O scheduler: which of the requests queued for a disk
//! goes to the device next.
//!
//! Requests of a priority class and direction are sorted by sector and listed
//! by arrival. A batch goes out in ascending sector order, reads or writes,
//! until it is `fifo_batch` long or its end is reached; the next starts at the
//! request that waited longest if that one's time is up. Reads are preferred
//! over writes `writes_starved` times in a row, and a class over the lower
//! ones for as long as it has requests queued or at the device, except over
//! those that waited for `prio_aging_expire`.
//!
//! Everything here is a data structure under its owner's lock
//! ([`crate::dispatch`]) and told the time, in milliseconds.
//!
//! LINUX-GAP: two queued requests are not merged with each other, neither when
//! a third that is merged into one makes them adjacent nor when one is inserted
//! next to the other. There are no zoned disks, so no zone locking.

use crate::tcb_map::TcbMap;
use alloc::vec::Vec;
use narf_lib::tcb_arena::TcbDeque;

mod tests;

/// `enum dd_data_dir`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Dir {
    Read = 0,
    Write = 1,
}

/// `enum dd_prio`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Prio {
    RealTime = 0,
    BestEffort = 1,
    Idle = 2,
}

const PRIOS: [Prio; 3] = [Prio::RealTime, Prio::BestEffort, Prio::Idle];

impl Prio {
    /// `ioprio_class_to_prio` of an I/O priority's class.
    pub(crate) fn of(ioprio: u16) -> Self {
        match ioprio >> 13 {
            1 => Self::RealTime,
            3 => Self::Idle,
            _ => Self::BestEffort,
        }
    }
}

/// A setting in `/sys/block/<disk>/queue/iosched/`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Tunable {
    /// Milliseconds after which a read is not to be passed over.
    ReadExpire,
    /// The same for a write.
    WriteExpire,
    /// Batches of reads that may go before a waiting write.
    WritesStarved,
    /// Look for a request that a submission ends at.
    FrontMerges,
    /// Scheduler tags of a hardware queue that writes may take.
    AsyncDepth,
    /// Requests in a batch.
    FifoBatch,
    /// Milliseconds after which a request goes before higher classes.
    PrioAgingExpire,
}

impl Tunable {
    /// `deadline_attrs`.
    pub const ALL: [Self; 7] = [
        Self::ReadExpire,
        Self::WriteExpire,
        Self::WritesStarved,
        Self::FrontMerges,
        Self::AsyncDepth,
        Self::FifoBatch,
        Self::PrioAgingExpire,
    ];

    pub fn name(self) -> &'static str {
        match self {
            Self::ReadExpire => "read_expire",
            Self::WriteExpire => "write_expire",
            Self::WritesStarved => "writes_starved",
            Self::FrontMerges => "front_merges",
            Self::AsyncDepth => "async_depth",
            Self::FifoBatch => "fifo_batch",
            Self::PrioAgingExpire => "prio_aging_expire",
        }
    }

    /// `STORE_INT` / `STORE_JIFFIES`: what a stored value is cut to.
    fn clamp(self, value: i32) -> i32 {
        match self {
            Self::WritesStarved => value,
            Self::FrontMerges => value.clamp(0, 1),
            Self::AsyncDepth => value.max(1),
            _ => value.max(0),
        }
    }
}

/// `struct io_stats_per_prio`.
#[derive(Default)]
struct Stats {
    inserted: u32,
    dispatched: u32,
    completed: u32,
}

/// A request's place: its sector, then its arrival.
type Key = (u64, u64);

/// A request in arrival order.
struct Waiting {
    sector: u64,
    /// When it came, and when its time is up (`rq->fifo_time`).
    since: u64,
    expires: u64,
}

/// `struct dd_per_prio`, one direction of it.
struct Queue<T> {
    /// `sort_list`.
    sorted: TcbMap<Key, T>,
    /// `fifo_list`, by arrival number.
    fifo: TcbMap<u64, Waiting>,
    /// Sector of the request last dispatched.
    latest: u64,
}

impl<T> Default for Queue<T> {
    fn default() -> Self {
        Self {
            sorted: TcbMap::new(),
            fifo: TcbMap::new(),
            latest: 0,
        }
    }
}

impl<T> Queue<T> {
    /// `deadline_next_request`: the first at or after the last one.
    fn next(&self) -> Option<Key> {
        self.sorted
            .range((self.latest, 0)..)
            .next()
            .map(|(k, _)| *k)
    }

    /// `deadline_fifo_request`, and whether its time is up
    /// (`deadline_check_fifo`).
    fn first(&self, now: u64) -> Option<(Key, bool)> {
        let (seq, w) = self.fifo.first_key_value()?;
        Some(((w.sector, *seq), w.expires <= now))
    }

    /// `deadline_remove_request`.
    fn remove(&mut self, key: Key) -> Option<T> {
        self.fifo.remove(&key.1);
        self.sorted.remove(&key)
    }
}

/// One class: its queues by [`Dir`].
struct Class<T> {
    queues: [Queue<T>; 2],
    stats: Stats,
}

impl<T> Default for Class<T> {
    fn default() -> Self {
        Self {
            queues: [Queue::default(), Queue::default()],
            stats: Stats::default(),
        }
    }
}

impl<T> Class<T> {
    /// `dd_queued`: requests inserted and not completed, wherever they are.
    fn queued(&self) -> u32 {
        self.stats.inserted.wrapping_sub(self.stats.completed)
    }
}

/// Where a request sits.
#[derive(Clone, Copy)]
struct Place {
    prio: Prio,
    dir: Dir,
    key: Key,
}

/// `struct deadline_data`, for requests `T`.
pub(crate) struct Deadline<T> {
    classes: [Class<T>; 3],
    /// Requests that go before all others (`dd->dispatch`).
    head: TcbDeque<(Prio, T)>,
    /// The latest time told, in milliseconds.
    clock: u64,
    last_dir: Dir,
    batching: u32,
    starved: u32,
    arrivals: u64,
    /// `q->last_merge`.
    last_merge: Option<Place>,
    read_expire: i32,
    write_expire: i32,
    writes_starved: i32,
    front_merges: i32,
    fifo_batch: i32,
    prio_aging_expire: i32,
    /// `None` until set: all the scheduler tags.
    async_depth: Option<i32>,
}

/// Counters for `/sys/kernel/debug/block/<disk>/sched/`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SchedState {
    /// Requests of the present batch.
    pub batching: u32,
    /// Times reads went before writes.
    pub starved: u32,
    /// Requests queued or at the device, by class.
    pub queued: [u32; 3],
    /// Requests at the device, by class.
    pub owned_by_driver: [u32; 3],
}

impl<T> Deadline<T> {
    /// `dd_init_sched`.
    pub(crate) fn new() -> Self {
        Self {
            classes: [Class::default(), Class::default(), Class::default()],
            head: TcbDeque::new(),
            clock: 0,
            last_dir: Dir::Write,
            batching: 0,
            starved: 0,
            arrivals: 0,
            last_merge: None,
            read_expire: 500,
            write_expire: 5000,
            writes_starved: 2,
            front_merges: 1,
            fifo_batch: 16,
            prio_aging_expire: 10_000,
            async_depth: None,
        }
    }

    pub(crate) fn tunable(&self, which: Tunable, nr_requests: u32) -> i32 {
        match which {
            Tunable::ReadExpire => self.read_expire,
            Tunable::WriteExpire => self.write_expire,
            Tunable::WritesStarved => self.writes_starved,
            Tunable::FrontMerges => self.front_merges,
            Tunable::AsyncDepth => self
                .async_depth
                .unwrap_or(i32::try_from(nr_requests).unwrap_or(i32::MAX)),
            Tunable::FifoBatch => self.fifo_batch,
            Tunable::PrioAgingExpire => self.prio_aging_expire,
        }
    }

    pub(crate) fn set_tunable(&mut self, which: Tunable, value: i32) {
        let value = which.clamp(value);
        match which {
            Tunable::ReadExpire => self.read_expire = value,
            Tunable::WriteExpire => self.write_expire = value,
            Tunable::WritesStarved => self.writes_starved = value,
            Tunable::FrontMerges => self.front_merges = value,
            Tunable::AsyncDepth => self.async_depth = Some(value),
            Tunable::FifoBatch => self.fifo_batch = value,
            Tunable::PrioAgingExpire => self.prio_aging_expire = value,
        }
    }

    /// `dd_depth_updated`: `async_depth` is all of a new `nr_requests`.
    /// LINUX-GAP: 6.8 calls it before `nr_requests` changes, and so sets the
    /// old one.
    pub(crate) fn depth_updated(&mut self) {
        self.async_depth = None;
    }

    pub(crate) fn state(&self) -> SchedState {
        let of = |f: fn(&Class<T>) -> u32| {
            let [rt, be, idle] = &self.classes;
            [f(rt), f(be), f(idle)]
        };
        SchedState {
            batching: self.batching,
            starved: self.starved,
            queued: of(Class::queued),
            owned_by_driver: of(|c| c.stats.dispatched.wrapping_sub(c.stats.completed)),
        }
    }

    fn queue(&mut self, prio: Prio, dir: Dir) -> &mut Queue<T> {
        &mut self.classes[prio as usize].queues[dir as usize]
    }

    /// `dd_insert_request`: queue `item`, which starts at `sector`.
    pub(crate) fn insert(&mut self, item: T, prio: Prio, dir: Dir, sector: u64, now: u64) {
        let now = self.advance(now);
        let expire = match dir {
            Dir::Read => self.read_expire,
            Dir::Write => self.write_expire,
        };
        let seq = self.arrivals;
        self.arrivals += 1;
        let key = (sector, seq);
        self.count_in(prio);
        let queue = self.queue(prio, dir);
        queue.sorted.insert(key, item);
        queue.fifo.insert(
            seq,
            Waiting {
                sector,
                since: now,
                expires: now.saturating_add(expire as u64),
            },
        );
        if self.last_merge.is_none() {
            self.last_merge = Some(Place { prio, dir, key });
        }
    }

    /// The clocks of two CPUs may differ by a little; a request must not come
    /// later than now.
    fn advance(&mut self, now: u64) -> u64 {
        self.clock = self.clock.max(now);
        self.clock
    }

    fn count_in(&mut self, prio: Prio) {
        let stats = &mut self.classes[prio as usize].stats;
        stats.inserted = stats.inserted.wrapping_add(1);
    }

    fn count_out(&mut self, prio: Prio) {
        let stats = &mut self.classes[prio as usize].stats;
        stats.dispatched = stats.dispatched.wrapping_add(1);
    }

    /// `dd_insert_request` at the head: `item` goes before all others.
    pub(crate) fn insert_head(&mut self, item: T, prio: Prio) {
        self.count_in(prio);
        self.head.push_back((prio, item));
    }

    /// Have the writes queued go before all else, by class and sector.
    pub(crate) fn expedite_writes(&mut self) {
        if self.last_merge.is_some_and(|p| p.dir == Dir::Write) {
            self.last_merge = None;
        }
        for prio in PRIOS {
            let queue = self.queue(prio, Dir::Write);
            queue.fifo.clear();
            let sorted = core::mem::take(&mut queue.sorted);
            for item in sorted.into_values() {
                self.head.push_back((prio, item));
            }
        }
    }

    /// No request is queued.
    pub(crate) fn is_empty(&self) -> bool {
        self.iter().next().is_none()
    }

    /// `elv_merge`: merge a submission of `sectors` ones at `sector` into a
    /// queued request of its class and direction. `join` does it if the two
    /// go together, and tells whether the submission went in front. With
    /// `simple` (`QUEUE_FLAG_NOXMERGES`) only the request last merged with is
    /// tried.
    pub(crate) fn merge<R>(
        &mut self,
        prio: Prio,
        dir: Dir,
        sector: u64,
        sectors: u64,
        simple: bool,
        mut join: impl FnMut(&T) -> Option<(R, bool)>,
    ) -> Option<R> {
        let last = self
            .last_merge
            .filter(|p| p.prio == prio && p.dir == dir)
            .map(|p| p.key);
        let front_merges = self.front_merges != 0;
        let queue = self.queue(prio, dir);
        let mut candidates = [last, None, None];
        if !simple {
            // The one before it (`elv_rqhash_find`) and the one after it
            // (`dd_request_merge`).
            candidates[1] = queue
                .sorted
                .range(..(sector, 0))
                .next_back()
                .map(|(k, _)| *k);
            if front_merges {
                let end = sector.saturating_add(sectors);
                candidates[2] = queue
                    .sorted
                    .range((end, 0)..)
                    .next()
                    .map(|(k, _)| *k)
                    .filter(|k| k.0 == end);
            }
        }
        let (mut key, (joined, front)) = candidates
            .into_iter()
            .flatten()
            .find_map(|key| Some((key, join(queue.sorted.get(&key)?)?)))?;
        if front {
            // `dd_request_merged`: it starts earlier now.
            if let Some(item) = queue.sorted.remove(&key) {
                key.0 = sector;
                queue.sorted.insert(key, item);
            }
            if let Some(w) = queue.fifo.get_mut(&key.1) {
                w.sector = sector;
            }
        }
        self.last_merge = Some(Place { prio, dir, key });
        Some(joined)
    }

    /// Take a request off its queue.
    fn take(&mut self, place: Place) -> Option<T> {
        if self.last_merge.is_some_and(|p| p.key.1 == place.key.1) {
            self.last_merge = None;
        }
        self.queue(place.prio, place.dir).remove(place.key)
    }

    /// `__dd_dispatch_request`: the request of class `prio` to go next, if it
    /// came at `latest` or before.
    fn dispatch_class(&mut self, prio: Prio, latest: u64, now: u64) -> Option<T> {
        let [reads, writes] = &self.classes[prio as usize].queues;
        let of = |dir| match dir {
            Dir::Read => reads,
            Dir::Write => writes,
        };
        let batch = of(self.last_dir)
            .next()
            // Compared as unsigned numbers, as `starved` below.
            .filter(|_| self.batching < self.fifo_batch as u32);
        let key = match batch {
            Some(key) => key,
            None => {
                let dir = if !reads.fifo.is_empty() {
                    let starved = self.starved;
                    if !writes.fifo.is_empty() {
                        self.starved = starved.wrapping_add(1);
                    }
                    if !writes.fifo.is_empty() && starved >= self.writes_starved as u32 {
                        self.starved = 0;
                        Dir::Write
                    } else {
                        Dir::Read
                    }
                } else if !writes.fifo.is_empty() {
                    self.starved = 0;
                    Dir::Write
                } else {
                    return None;
                };
                let (first, expired) = of(dir).first(now)?;
                // From the start again if the oldest one's time is up or
                // nothing follows the last.
                let key = of(dir).next().filter(|_| !expired).unwrap_or(first);
                self.last_dir = dir;
                self.batching = 0;
                key
            }
        };
        let place = Place {
            prio,
            dir: self.last_dir,
            key,
        };
        // `started_after`, by the time it came. Linux derives that from the
        // expiry, which is off once `read_expire` or `write_expire` changes.
        if of(place.dir).fifo.get(&key.1)?.since > latest {
            return None;
        }
        self.batching += 1;
        let item = self.take(place)?;
        // `dd_start_request`.
        self.queue(prio, place.dir).latest = key.0;
        self.count_out(prio);
        Some(item)
    }

    /// `dd_dispatch_request`: the request to go to the device next. The owner
    /// calls [`Self::completed`] when it is done.
    pub(crate) fn dispatch(&mut self, now: u64) -> Option<T> {
        let now = self.advance(now);
        if let Some((prio, item)) = self.head.pop_front() {
            self.count_out(prio);
            return Some(item);
        }
        // `dd_dispatch_prio_aged_requests`.
        let busy = self.classes.iter().filter(|c| c.queued() != 0).count();
        if let Some(latest) = now
            .checked_sub(self.prio_aging_expire as u64)
            .filter(|_| busy >= 2)
        {
            for prio in [Prio::BestEffort, Prio::Idle] {
                if let Some(item) = self.dispatch_class(prio, latest, now) {
                    return Some(item);
                }
            }
        }
        for prio in PRIOS {
            if let Some(item) = self.dispatch_class(prio, now, now) {
                return Some(item);
            }
            // Lower classes wait also for this one's requests at the device.
            if self.classes[prio as usize].queued() != 0 {
                return None;
            }
        }
        None
    }

    /// `dd_finish_request`: a request of class `prio` is done.
    pub(crate) fn completed(&mut self, prio: Prio) {
        let stats = &mut self.classes[prio as usize].stats;
        stats.completed = stats.completed.wrapping_add(1);
    }

    /// Withdraw the request `is` tells, which then is [`Self::completed`].
    pub(crate) fn withdraw(&mut self, is: impl Fn(&T) -> bool) -> Option<T> {
        let at = self.head.iter().position(|(_, item)| is(item));
        if let Some(at) = at {
            let mut taken = None;
            let mut index = 0;
            let mut kept = TcbDeque::new();
            while let Some(entry) = self.head.pop_front() {
                if index == at {
                    taken = Some(entry);
                } else {
                    kept.push_back(entry);
                }
                index += 1;
            }
            self.head = kept;
            let (prio, item) = taken?;
            self.count_out(prio);
            return Some(item);
        }
        let place = PRIOS.into_iter().find_map(|prio| {
            [Dir::Read, Dir::Write].into_iter().find_map(|dir| {
                let queue = &self.classes[prio as usize].queues[dir as usize];
                let (key, _) = queue.sorted.iter().find(|(_, item)| is(item))?;
                Some(Place {
                    prio,
                    dir,
                    key: *key,
                })
            })
        })?;
        // As one that went out and is done.
        self.count_out(place.prio);
        self.take(place)
    }

    /// The requests queued.
    pub(crate) fn iter(&self) -> impl Iterator<Item = &T> {
        let queues = self.classes.iter().flat_map(|c| &c.queues);
        let head = self.head.iter().map(|(_, item)| item);
        head.chain(queues.flat_map(|q| q.sorted.values()))
    }

    /// The requests queued, in the order they came but for those at the head.
    pub(crate) fn into_requests(self) -> Vec<T> {
        let mut all: Vec<(u64, T)> = self
            .classes
            .into_iter()
            .flat_map(|c| c.queues)
            .flat_map(|q| q.sorted)
            .map(|((_, seq), item)| (seq, item))
            .collect();
        all.sort_by_key(|(seq, _)| *seq);
        let mut head_deque = self.head;
        let head = core::iter::from_fn(move || head_deque.pop_front()).map(|(_, item)| item);
        head.chain(all.into_iter().map(|(_, item)| item)).collect()
    }
}
