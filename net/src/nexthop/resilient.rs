// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md (`net/ipv4/nexthop.c`).

//! Groups that keep a flow where it is (NEXTHOP_GRP_TYPE_RES).
//!
//! The hash of a flow names a bucket, and a bucket leads to a member. When the members
//! or their weights change, each member is to have as many of the buckets as its weight
//! says, but a bucket that packets still use stays with its member: it moves once it
//! was idle for some time, or once the group was unbalanced for too long. So only the
//! flows of a member that is gone go elsewhere at once.
//!
//! A group has one [`Table`] for as long as it is there, and packets read it without a
//! lock. It changes with the lock of the objects of its namespace held, for one table
//! at a time.

use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, Ordering};

use narf_lib::errno::ENOMEM;
use narf_lib::tcb_arena::{TcbArc, TcbVec};
use narf_lib::tcb_map::{TcbChunks, TcbMap};
use narf_scheduler::narf_time::{monotonic_ns, timer::ns_to_jiffies};
use narf_scheduler::workqueue::{self, DelayedWork, WorkFn, WorkRef};

use super::{Group, Member, Nexthop, Objects, Shape, Shown, OBJECTS};

/// `NH_RES_DEFAULT_IDLE_TIMER`.
const IDLE_NS: u64 = 120 * 1_000_000_000;
/// `NH_RES_UPKEEP_DW_MINIMUM_INTERVAL`.
const PAUSE_NS: u64 = 500_000_000;
/// The buckets of one allocation, which are less than a page.
const CHUNK: usize = 128;

/// What a request says of the buckets (`nh_grp_res_*` of `struct nh_config`).
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct Config {
    /// How many there are, not 0. The group that is there has as many already.
    pub(crate) buckets: Option<u16>,
    /// How long no packet took a bucket that is idle.
    pub(crate) idle_ns: Option<u64>,
    /// How long a group is unbalanced before buckets that are in use move too; with 0
    /// they never do.
    pub(crate) unbalanced_ns: Option<u64>,
}

/// `struct nh_res_bucket`.
#[derive(Debug, Default)]
pub(crate) struct Bucket {
    /// The number of its member, and in the lower half its place among the members.
    member: AtomicU64,
    /// `used_time`: when a packet took it last.
    used_ns: AtomicU64,
    /// `migrated_time`: when it got its member. As long as this is the time of the
    /// last packet, there was none.
    moved_ns: AtomicU64,
}

impl Bucket {
    fn member(&self) -> (u32, usize) {
        let held = self.member.load(Ordering::Relaxed);
        ((held >> 32) as u32, held as u32 as usize)
    }

    fn lead_to(&self, id: u32, place: usize) {
        let held = (u64::from(id) << 32) | place as u64;
        self.member.store(held, Ordering::Relaxed);
    }

    /// `nh_res_bucket_set_idle`.
    fn set_idle(&self, now: u64) {
        self.used_ns.store(now, Ordering::Relaxed);
        self.moved_ns.store(now, Ordering::Relaxed);
    }

    /// `nh_res_bucket_set_busy`: a packet takes it.
    pub(super) fn set_busy(&self) {
        self.used_ns.store(monotonic_ns(), Ordering::Relaxed);
    }

    /// `nh_res_bucket_idle_point`: when it is idle if no packet comes.
    fn idle_at(&self, idle_ns: u64, now: u64) -> u64 {
        let used = self.used_ns.load(Ordering::Relaxed);
        if used == self.moved_ns.load(Ordering::Relaxed) {
            return now;
        }
        used.saturating_add(idle_ns)
    }

    /// The number of its member.
    pub(crate) fn member_id(&self) -> u32 {
        self.member().0
    }

    /// `nh_res_bucket_idle_time`, in ns.
    pub(crate) fn idle_ns(&self) -> u64 {
        monotonic_ns().saturating_sub(self.used_ns.load(Ordering::Relaxed))
    }
}

/// `struct nh_res_table`.
#[derive(Debug)]
pub(crate) struct Table {
    chunks: TcbVec<TcbVec<Bucket>>,
    len: u16,
    idle_ns: AtomicU64,
    unbalanced_ns: AtomicU64,
    /// `unbalanced_since`; 0 while each member has the buckets that it should have.
    since_ns: AtomicU64,
    /// When it is to be looked at: 0 for at once, `u64::MAX` while it is balanced.
    due_ns: AtomicU64,
}

impl Table {
    /// The bytes of a table with so many buckets.
    pub(super) fn memory(buckets: u16) -> usize {
        size_of::<Self>() + usize::from(buckets) * size_of::<Bucket>()
    }

    /// `nexthop_res_table_alloc`: no bucket has a member yet.
    pub(super) fn new(buckets: u16, config: &Config) -> Result<TcbArc<Self>, i32> {
        let full = |()| ENOMEM as i32;
        let mut left = usize::from(buckets);
        let mut chunks = TcbVec::new();
        let count = left.div_ceil(CHUNK);
        chunks.try_reserve_exact(count).map_err(full)?;
        while left > 0 {
            let len = left.min(CHUNK);
            let mut chunk = TcbVec::new();
            chunk.try_reserve_exact(len).map_err(full)?;
            chunk.resize_with(len, Bucket::default);
            chunks.push(chunk);
            left -= len;
        }
        Ok(TcbArc::new(Self {
            chunks,
            len: buckets,
            idle_ns: AtomicU64::new(config.idle_ns.unwrap_or(IDLE_NS)),
            unbalanced_ns: AtomicU64::new(config.unbalanced_ns.unwrap_or(0)),
            since_ns: AtomicU64::new(0),
            due_ns: AtomicU64::new(0),
        }))
    }

    /// The timers that a request gives to a group that is there.
    pub(super) fn set_timers(&self, config: &Config) {
        if let Some(idle_ns) = config.idle_ns {
            self.idle_ns.store(idle_ns, Ordering::Relaxed);
        }
        if let Some(unbalanced_ns) = config.unbalanced_ns {
            self.unbalanced_ns.store(unbalanced_ns, Ordering::Relaxed);
        }
    }

    /// The members changed: it is to be looked at once the lock is given back.
    pub(super) fn note_change(&self) {
        self.due_ns.store(0, Ordering::Relaxed);
    }

    /// `num_nh_buckets`.
    pub(crate) fn count(&self) -> u16 {
        self.len
    }

    pub(crate) fn bucket(&self, at: u16) -> &Bucket {
        let at = usize::from(at);
        &self.chunks[at / CHUNK][at % CHUNK]
    }

    fn buckets(&self) -> impl Iterator<Item = &Bucket> {
        self.chunks.iter().flat_map(|chunk| chunk.iter())
    }

    /// The idle timer and the unbalanced timer, in ns.
    pub(crate) fn timers(&self) -> (u64, u64) {
        (
            self.idle_ns.load(Ordering::Relaxed),
            self.unbalanced_ns.load(Ordering::Relaxed),
        )
    }

    /// `nh_res_table_unbalanced_time`: for how long it is unbalanced, in ns.
    pub(crate) fn unbalanced_for(&self) -> u64 {
        match self.since_ns.load(Ordering::Relaxed) {
            0 => 0,
            since => monotonic_ns().saturating_sub(since),
        }
    }
}

impl Group {
    /// `nexthop_select_path_res`: the bucket of a flow with `hash`, and its member,
    /// whether the neighbour of that answers or not.
    pub(super) fn select_bucket<'a>(
        &'a self,
        table: &'a Table,
        hash: u32,
    ) -> (&'a Member, &'a Bucket) {
        let bucket = table.bucket((hash % u32::from(table.len)) as u16);
        let member = self.member_of(bucket).unwrap_or(&self.members[0]);
        (member, bucket)
    }

    /// The member that `bucket` leads to. There may be none only while the members
    /// change.
    pub(crate) fn member_of(&self, bucket: &Bucket) -> Option<&Member> {
        let (id, place) = bucket.member();
        let named = self.members.get(place).filter(|member| member.id == id);
        // Where the members change right now the place may be another one.
        named.or_else(|| self.members.iter().find(|member| member.id == id))
    }

    /// The buckets that each member should have (`wants_buckets`).
    fn wanted(&self, buckets: u16) -> Vec<u32> {
        let total: u64 = self.members.iter().map(|m| u64::from(m.weight)).sum();
        let (mut sum, mut before) = (0, 0);
        let share = |member: &Member| {
            sum += u64::from(member.weight);
            // `DIV_ROUND_CLOSEST_ULL`.
            let bound = ((u64::from(buckets) * sum + total / 2) / total) as u32;
            bound - core::mem::replace(&mut before, bound)
        };
        self.members.iter().map(share).collect()
    }

    /// `nh_res_table_migrate_buckets`, `nh_res_group_rebalance` and
    /// `nh_res_table_upkeep`: move the buckets that may move from the members with too
    /// many to those with too few, and the ones without a member. Returns those that
    /// moved, and when to look again if some are left.
    fn keep_up(&self, table: &Table, now: u64) -> (TcbChunks<u16>, Option<u64>) {
        let members = &self.members;
        let wanted = self.wanted(table.len);
        let places: TcbMap<u32, usize> = members.iter().map(|m| m.id).zip(0..).collect();
        let is_at = |id: u32, place: usize| members.get(place).is_some_and(|m| m.id == id);
        let mut counts = alloc::vec![0u32; members.len()];
        for bucket in table.buckets() {
            let (id, mut place) = bucket.member();
            if !is_at(id, place) {
                let Some(at) = places.get(&id) else {
                    // It has none.
                    continue;
                };
                place = *at;
                bucket.lead_to(id, place);
            }
            counts[place] += 1;
        }
        // `uw_nh_entries`: the last one is filled first.
        let is_under = |at: &usize| counts[*at] < wanted[*at];
        let mut under: TcbChunks<usize> = (0..members.len()).filter(is_under).collect();
        let since = match table.since_ns.load(Ordering::Relaxed) {
            0 => now.max(1),
            since => since,
        };
        let (idle_ns, unbalanced_ns) = table.timers();
        let forced_at = match unbalanced_ns {
            0 => u64::MAX,
            unbalanced_ns => since.saturating_add(unbalanced_ns),
        };
        let mut due = now.saturating_add(match unbalanced_ns {
            0 => idle_ns,
            unbalanced_ns => unbalanced_ns,
        });
        let mut moved = TcbChunks::new();
        for (bucket, at) in table.buckets().zip(0u16..) {
            let Some(&to) = under.last() else {
                break;
            };
            // `nh_res_bucket_should_migrate`.
            let (id, place) = bucket.member();
            if is_at(id, place) {
                if counts[place] <= wanted[place] {
                    continue;
                }
                let idle_at = bucket.idle_at(idle_ns, now);
                if now < idle_at && now <= forced_at {
                    due = due.min(idle_at).min(forced_at);
                    continue;
                }
                counts[place] -= 1;
            }
            counts[to] += 1;
            bucket.lead_to(members[to].id, to);
            bucket.set_idle(now);
            moved.push(at);
            if counts[to] == wanted[to] {
                under.pop();
            }
        }
        let is_left = !under.is_empty();
        let next = is_left.then(|| due.max(now.saturating_add(PAUSE_NS)));
        let since = if is_left { since } else { 0 };
        table.since_ns.store(since, Ordering::Relaxed);
        table
            .due_ns
            .store(next.unwrap_or(u64::MAX), Ordering::Relaxed);
        (moved, next)
    }
}

impl Objects {
    /// The group `id` with its table, if it has one.
    fn resilient(&self, id: u32) -> Option<(&TcbArc<Nexthop>, TcbArc<Group>, TcbArc<Table>)> {
        let nh = &self.by_id.get(&id)?.nh;
        let Shape::Group(group) = nh.shape() else {
            return None;
        };
        let table = group.table.clone()?;
        Some((nh, group, table))
    }

    /// The groups whose tables `is_due` picks by when they are to be looked at, and the
    /// first time of the others.
    fn unbalanced(&self, is_due: impl Fn(u64) -> bool) -> (TcbChunks<TcbArc<Nexthop>>, u64) {
        let (mut due, mut next) = (TcbChunks::new(), u64::MAX);
        for id in self.unbalanced.keys() {
            let Some((nh, _, table)) = self.resilient(*id) else {
                continue;
            };
            let at = table.due_ns.load(Ordering::Relaxed);
            if is_due(at) {
                due.push(nh.clone());
            } else {
                next = next.min(at);
            }
        }
        (due, next)
    }

    /// [`Group::keep_up`] for the group `id`. Returns it with the buckets that moved.
    fn keep_up(&mut self, id: u32, now: u64) -> Option<(Shown, TcbChunks<u16>, Option<u64>)> {
        let (_, group, table) = self.resilient(id)?;
        let (moved, next) = group.keep_up(&table, now);
        if next.is_none() {
            self.unbalanced.remove(&id);
        }
        Some((self.by_id.get(&id)?.shown(), moved, next))
    }
}

/// Look at the tables of the groups `due`, and have the work look at them again. The
/// listeners hear of the buckets that moved if they are to be `told`.
fn look_at(due: &TcbChunks<TcbArc<Nexthop>>, now: u64, told: bool) {
    for nh in due {
        let objects = OBJECTS.of(nh.net_ns_id);
        let mut objects = objects.lock();
        // Another one may have its number.
        let looked = if nh.is_dead() {
            None
        } else {
            objects.keep_up(nh.id, now)
        };
        drop(objects);
        let Some((shown, moved, next)) = looked else {
            continue;
        };
        if let Some(next) = next {
            arm_at(next);
        }
        if told {
            let moved: Vec<u16> = moved.into_iter().collect();
            crate::netlink_route::tell_buckets(nh.net_ns_id, &shown, &moved);
        }
    }
}

/// `replace_nexthop_grp_res`: look at the tables of namespace `net_ns_id` whose members
/// changed. The message about the group tells the listeners.
pub(super) fn settle(net_ns_id: u64) {
    let (due, _) = OBJECTS.of(net_ns_id).lock().unbalanced(|at| at == 0);
    look_at(&due, monotonic_ns(), false);
}

/// `nh_res_table_upkeep_dw`, for all tables whose time has come at `now`.
pub(crate) fn upkeep(now: u64) {
    let (mut due, mut next) = (TcbChunks::new(), u64::MAX);
    OBJECTS.for_each(|objects| {
        let (own, at) = objects.unbalanced(|at| at <= now);
        due.extend(own);
        next = next.min(at);
    });
    if next != u64::MAX {
        arm_at(next);
    }
    look_at(&due, now, true);
}

static UPKEEP_WORK: DelayedWork = DelayedWork::new(WorkFn::Sync(upkeep_fn), false);

/// When `UPKEEP_WORK` is due (monotonic ns); `u64::MAX` while no table waits.
static DUE_NS: AtomicU64 = AtomicU64::new(u64::MAX);

fn upkeep_fn(_: WorkRef) {
    // First, so that whoever arms the work from here on is not overlooked.
    DUE_NS.store(u64::MAX, Ordering::Release);
    upkeep(monotonic_ns());
}

/// Have the work look at the tables at `wanted`, if it is not due before.
fn arm_at(wanted: u64) {
    let now = monotonic_ns();
    let before = DUE_NS.fetch_min(wanted, Ordering::AcqRel);
    let wq = workqueue::system_power_efficient_wq();
    if before <= now {
        // It is about to run. This does nothing unless it never got to be queued.
        // SAFETY: the delayed work is a static.
        unsafe { workqueue::queue_delayed_work(wq, &UPKEEP_WORK, 1) };
        return;
    }
    if before <= wanted {
        return;
    }
    // Between taking the work and setting its timer nobody else can take it: whoever
    // tries waits for this task, which therefore keeps its CPU.
    let _pin = narf_scheduler::preempt_disable();
    let mut at = wanted;
    loop {
        let delay = ns_to_jiffies(at.saturating_sub(now)).max(1);
        // SAFETY: the delayed work is a static.
        unsafe { workqueue::mod_delayed_work(wq, &UPKEEP_WORK, delay) };
        // Somebody else may have asked for an earlier run meanwhile and been
        // overwritten just now.
        let due = DUE_NS.load(Ordering::Acquire);
        if due >= at {
            return;
        }
        at = due;
    }
}
