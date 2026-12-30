// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! `cpu` controller — CPU weight, bandwidth and idle.
//!
//! Presents the v2 cpu interface and pushes the *effective* config for
//! a member — resolved from its whole ancestor chain — into the
//! scheduler as a `CgroupCpuConfig`, separate from the task's
//! nice/RT priority.
//!
//! ## Hierarchy model
//!
//! - **`cpu.weight` / `cpu.weight.nice`**: hierarchical. The effective
//!   weight is the normalised product down the chain,
//!   `100 * Π (w_level / 100)`, clamped to 1..=10000 — so a leaf at 200
//!   under a parent at 200 is effectively 400 against a default-weight
//!   sibling subtree, a leaf at 200 under a parent at 50 is 100, and
//!   the root's default 100 is neutral instead of overwriting the leaf
//!   (the old attach-order bug: the chain walk applied root last).
//!   Linux additionally normalises each level by the sum of sibling
//!   weights (group scheduling entities); NARF has no per-level entity
//!   runqueues, so sibling-sum normalisation is the documented
//!   remainder — relative shares between two subtrees are still
//!   proportional to their effective weights. The scheduler charges
//!   fair-class vruntime at `elapsed * 100 / effective_weight`.
//! - **`cpu.max` (quota/period) + `cpu.max.burst`**: enforced. Every
//!   level with a quota publishes a scheduler quota group that names
//!   the next one above it; a member carries the nearest, and takes the
//!   time for each run from that one and from all above, however many
//!   there are. So each cap is per-cgroup across all threads/processes
//!   and CPUs, throttling the group for the rest of the period once
//!   quota (+burst carry) is spent. `cpu.stat` reports the group's real
//!   nr_periods/nr_throttled/throttled_usec/nr_bursts/burst_usec.
//! - **`cpu.idle`**: enforced. Idle on any ancestor demotes the
//!   member's fair-class picks below non-idle fair peers.
//! - **`cpu.uclamp.min` / `cpu.uclamp.max`**: enforced. What a level asks
//!   for is held below what the levels above it have left, and its minimum
//!   below its maximum (`cpu_util_update_eff`). The scheduler holds what a
//!   task asks for between the two, and everything below the
//!   `kernel.sched_util_clamp_min` and `_max` of the system.
//! - **Attach/detach**: the chain walk calls `on_attach` leaf-first;
//!   only the leaf publishes (its effective config already includes
//!   every ancestor), so no ancestor can overwrite it afterwards. A
//!   tunable write at any level recomputes and republishes every
//!   direct member of the whole subtree in one batch. A task that is
//!   moved keeps its config until the new leaf publishes one, and an
//!   exit clears it; the task's own nice/RT priority is never touched
//!   either way.
//! - **`cpu.stat` `usage_usec`**: REAL (best-effort) — summed from the
//!   scheduler's per-task measured cycles for current members. See
//!   `cgroup_cycles_for`. `user_usec` / `system_usec` are not split
//!   out (the executor does not track the user/kernel boundary per
//!   task) and report zero with this comment.
//!
//! Linux ref: `kernel/sched/fair.c` (group scheduling, CFS bandwidth),
//! `Documentation/admin-guide/cgroup-v2.rst` §"CPU".

use crate::tcb_map::TcbMap;
use alloc::collections::{BTreeMap, BTreeSet};
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::any::Any;
use core::sync::atomic::{AtomicU64, Ordering};
use narf_lib::tcb_arena::{TcbArc, TcbWeak};

use narf_lib::sync::IrqSafeSpinLock;
use narf_scheduler::uclamp::Limits;
use narf_lib::sync::{lock_with_spare, IrqSafeSpinLock};

use super::controller::{Controller, ControllerState};
use super::CssRef;
use crate::FsError;

const FILES: &[&str] = &[
    "cpu.stat",
    "cpu.weight",
    "cpu.weight.nice",
    "cpu.max",
    "cpu.max.burst",
    "cpu.idle",
    "cpu.uclamp.min",
    "cpu.uclamp.max",
];

/// Scheduler cycles in µs, by the calibrated clock that `cpu.max` is converted
/// with.
#[cfg(feature = "cgroup")]
fn cycles_to_usec(cycles: u64) -> u64 {
    narf_time::cycles_to_ns(cycles) / 1000
}

/// Unique ids: one per `CpuState` instance, its leaf identity in
/// [`LEAF_BY_KEY`], and one per quota group in the scheduler. Never reused, so
/// a group that went can never alias a later one.
static NEXT_STATE_ID: AtomicU64 = AtomicU64::new(1);

/// Membership key (pid, or tid for a threaded placement) → the leaf
/// `CpuState` it attached at. The core walks the chain leaf-first
/// on both attach and detach; the first call for a key is the leaf,
/// later calls are ancestors that must not republish (that was the
/// root-overwrites-leaf bug). Detach at the leaf removes the entry.
static LEAF_BY_KEY: IrqSafeSpinLock<TcbMap<u64, Leaf>> = IrqSafeSpinLock::new(TcbMap::new());

/// The nearest level of a task. To look at more than the id, let go of the lock
/// first: the reference may turn out to be the last one.
#[derive(Clone)]
struct Leaf {
    id: u64,
    level: TcbWeak<CpuState>,
}

/// Whether the level `id` is the nearest one of `key`.
fn is_leaf_of(id: u64, key: u64) -> bool {
    LEAF_BY_KEY
        .lock()
        .get(&key)
        .is_some_and(|leaf| leaf.id == id)
}

/// Give `key` what its nearest level and those above allow it, and one that has
/// none the default. Whoever changes any of that calls this afterwards, and it
/// goes on until nothing has changed since: of several at the same time, the last
/// to publish has the last value.
///
/// Out of line, as `drop_parents` is: a drop of a level comes by here.
#[inline(never)]
fn publish(key: u64) {
    let allowed = || {
        let leaf = { LEAF_BY_KEY.lock().get(&key).cloned() };
        leaf.and_then(|leaf| leaf.level.upgrade()).map_or(
            narf_scheduler::CgroupCpuConfig {
                key,
                ..narf_scheduler::CgroupCpuConfig::DEFAULT
            },
            |level| level.effective_config(key),
        )
    };
    let mut config = allowed();
    loop {
        push_configs(&[(key, config)]);
        let after = allowed();
        if after == config {
            break;
        }
        config = after;
    }
}

#[derive(Debug)]
pub struct CpuController;

impl Controller for CpuController {
    fn name(&self) -> &'static str {
        "cpu"
    }

    fn new_state(
        &self,
        parent: Option<TcbArc<dyn ControllerState>>,
    ) -> TcbArc<dyn ControllerState> {
        let parent = parent
            .as_ref()
            .and_then(|p| p.as_any().downcast_ref::<CpuState>())
            .and_then(|p| p.me.upgrade());
        let state = TcbArc::new_cyclic(|me: &TcbWeak<CpuState>| CpuState {
            css: CssRef::new(),
            id: NEXT_STATE_ID.fetch_add(1, Ordering::Relaxed),
            me: me.clone(),
            parent,
            children: IrqSafeSpinLock::new(narf_lib::tcb_arena::TcbVec::new()),
            weight: IrqSafeSpinLock::new(100),
            // `cpu.max`: (quota, period); None quota = "max".
            quota: IrqSafeSpinLock::new(None),
            group: AtomicU64::new(0),
            period: IrqSafeSpinLock::new(100_000),
            burst: IrqSafeSpinLock::new(0),
            idle: IrqSafeSpinLock::new(0),
            clamps: IrqSafeSpinLock::new(Clamps::NEW),
            members: IrqSafeSpinLock::new(crate::tcb_map::TcbSet::new()),
            direct: IrqSafeSpinLock::new(crate::tcb_map::TcbSet::new()),
        });
        if let Some(parent) = &state.parent {
            parent.register_child(TcbArc::downgrade(&state));
        }
        state
    }
}

#[derive(Debug)]
pub struct CpuState {
    css: CssRef,
    id: u64,
    /// This state, for a child that is made to refer to it.
    me: TcbWeak<CpuState>,
    /// Parent cgroup's cpu state, for effective-config resolution.
    parent: Option<TcbArc<CpuState>>,
    /// Child cpu states (weak: the tree owns them), for subtree
    /// reapply on a tunable write.
    children: IrqSafeSpinLock<narf_lib::tcb_arena::TcbVec<TcbWeak<CpuState>>>,
    weight: IrqSafeSpinLock<u64>,
    quota: IrqSafeSpinLock<Option<u64>>,
    /// The quota group of the `cpu.max` that is set, or was last; 0 before the
    /// first one. A new one each time a limit is set where there was none, since
    /// a task may refer to the one before. Read with `quota` locked.
    group: AtomicU64,
    period: IrqSafeSpinLock<u64>,
    burst: IrqSafeSpinLock<u64>,
    idle: IrqSafeSpinLock<u64>,
    clamps: IrqSafeSpinLock<Clamps>,
    /// Keys attached at this level or below (the chain walk charges
    /// every ancestor). Drives `cpu.stat` usage.
    members: IrqSafeSpinLock<crate::tcb_map::TcbSet<u64>>,
    /// Keys whose leaf is this cgroup. Only these are published with
    /// this level's effective config.
    direct: IrqSafeSpinLock<crate::tcb_map::TcbSet<u64>>,
}

impl Drop for CpuState {
    #[inline(never)]
    fn drop(&mut self) {
        // Controller withdrawn (subtree_control "-cpu") or cgroup
        // removed while members were still published: restore them to
        // the default config instead of leaving a stale weight/quota
        // keyed to a dead state, and withdraw the quota group.
        let mut direct = super::ids_in(&self.direct);
        {
            // One that another level has taken over keeps what that one gave it.
            let mut leaf = LEAF_BY_KEY.lock();
            direct.retain(|key| leaf.get(key).is_some_and(|leaf| leaf.id == self.id));
            for key in &direct {
                leaf.remove(key);
            }
        }
        for key in direct {
            publish(key);
        }
        publish_quota_group(self.group.load(Ordering::Relaxed), None, 0, 0);
        super::drop_parents_tcb(self.parent.take(), |state| state.parent.take());
    }
}

/// `cpu.weight` (1..=10000) → nice (-20..=19). Finds the nice level
/// whose derived `cpu.weight` is closest to the requested value. Nice 0
/// ↔ weight 100 is the anchor; the mapping is a true inverse of
/// [`nice_to_weight`] at every table point.
fn weight_to_nice(weight: u64) -> i64 {
    let w = weight.clamp(1, 10000);
    let mut best = 0i64;
    let mut best_diff = u64::MAX;
    for nice in -20..=19 {
        let cw = nice_to_weight(nice);
        let diff = cw.abs_diff(w);
        if diff < best_diff {
            best_diff = diff;
            best = nice;
        }
    }
    best
}

/// nice (-20..=19) → `cpu.weight` (1..=10000). Scales the scheduler
/// load-weight so nice 0 ↔ weight 100 (Linux's default), matching the
/// kernel's `cpu.weight` presentation.
fn nice_to_weight(nice: i64) -> u64 {
    let n = nice.clamp(-20, 19);
    let load = u64::from(narf_scheduler::pelt::nice_weight(n as i8));
    // Scale so the nice-0 load (1024) presents as cpu.weight 100, with
    // round-to-nearest; clamp into the valid 1..=10000 range.
    ((load * 100 + 512) / 1024).clamp(1, 10000)
}

/// Whether `now` has another value than `published` for a key of both. A key
/// that came since was published by who made it.
fn differs<V: Copy + PartialEq>(published: &[(u64, V)], now: &[(u64, V)]) -> bool {
    let published: BTreeMap<u64, V> = published.iter().copied().collect();
    now.iter()
        .any(|(key, value)| published.get(key).is_some_and(|old| old != value))
}

/// Linux `SCHED_CAPACITY_SCALE`.
const WHOLE_CPU: u16 = narf_scheduler::cpu_capacity::SCHED_CAPACITY_SCALE as u16;
/// Linux `UCLAMP_PERCENT_SCALE`: a hundredth of a percent is one.
const PERCENT_SCALE: u32 = 10_000;

/// What a level asks for with `cpu.uclamp.min` and `cpu.uclamp.max` (Linux
/// `tg->uclamp_req` and `tg->uclamp_pct`).
#[derive(Clone, Copy, Debug)]
struct Clamps {
    asked: Limits,
    /// The same in hundredths of a percent, as they were written, the minimum
    /// first: the way back from the others is not exact.
    percent: [u32; 2],
}

impl Clamps {
    /// Linux `alloc_uclamp_sched_group`.
    const NEW: Self = Self {
        asked: Limits::NONE,
        percent: [0; 2],
    };

    /// Linux `cpu_uclamp_print`.
    fn show(&self, file: &str) -> String {
        let (value, percent) = match file {
            "cpu.uclamp.min" => (self.asked.min, self.percent[0]),
            _ => (self.asked.max, self.percent[1]),
        };
        if value == WHOLE_CPU {
            return String::from("max\n");
        }
        format!("{}.{:02}\n", percent / 100, percent % 100)
    }

    /// Linux `cpu_uclamp_write` with `capacity_from_percent`.
    fn store(&mut self, file: &str, text: &str) -> Result<(), FsError> {
        let percent = match text {
            "max" => PERCENT_SCALE,
            _ => u32::try_from(parse_percent(text)?)
                .ok()
                .filter(|&percent| percent <= PERCENT_SCALE)
                .ok_or(FsError::OutOfRange)?,
        };
        // `DIV_ROUND_CLOSEST_ULL`.
        let whole = u32::from(WHOLE_CPU);
        let value = ((percent * whole + PERCENT_SCALE / 2) / PERCENT_SCALE) as u16;
        if file == "cpu.uclamp.min" {
            (self.asked.min, self.percent[0]) = (value, percent);
        } else {
            (self.asked.max, self.percent[1]) = (value, percent);
        }
        Ok(())
    }
}

/// Linux `cgroup_parse_float` with two decimals: a number, in hundredths. A third
/// decimal rounds it, and what follows is not looked at. The decimals add to a
/// negative number too, so that "-0.5" is a half.
fn parse_percent(text: &str) -> Result<i64, FsError> {
    let text = text.trim_start();
    let (sign, text) = match text.strip_prefix('-') {
        Some(rest) => (-1, rest),
        None => (1, text),
    };
    let end = text
        .find(|c: char| !c.is_ascii_digit())
        .unwrap_or(text.len());
    let (whole, rest) = text.split_at(end);
    if whole.is_empty() || rest.starts_with(".-") {
        return Err(FsError::InvalidData);
    }
    let whole: i64 = whole.parse().map_err(|_| FsError::OutOfRange)?;
    let mut digits = rest
        .strip_prefix('.')
        .unwrap_or("")
        .bytes()
        .take_while(u8::is_ascii_digit)
        .map(|digit| i64::from(digit - b'0'));
    let mut next = || digits.next().unwrap_or(0);
    let hundredths = next() * 10 + next() + i64::from(next() >= 5);
    (sign * whole)
        .checked_mul(100)
        .and_then(|whole| whole.checked_add(hundredths))
        .ok_or(FsError::OutOfRange)
}

/// One level's contribution to the effective config.
struct Level {
    weight: u64,
    idle: bool,
    clamps: Limits,
    /// The level's quota group when it sets a `cpu.max`.
    quota: Option<u64>,
}

impl CpuState {
    fn register_child(&self, child: TcbWeak<CpuState>) {
        let mut children = lock_with_spare(|| self.children.lock(), 1);
        children.retain(|c| c.strong_count() > 0);
        children.push(child);
    }

    /// Whether the level `id` is above this one, near or far.
    fn is_below(&self, id: u64) -> bool {
        let mut level = self.parent.as_deref();
        while let Some(state) = level {
            if state.id == id {
                return true;
            }
            level = state.parent.as_deref();
        }
        false
    }

    /// `key` has this level as its nearest one now, and not the one it had.
    fn adopt(&self, key: u64) {
        self.members.lock().insert(key);
        self.direct.lock().insert(key);
        let leaf = Leaf {
            id: self.id,
            level: self.me.clone(),
        };
        let had = { LEAF_BY_KEY.lock().insert(key, leaf) };
        let had = had.filter(|had| had.id != self.id);
        if let Some(had) = had.and_then(|had| had.level.upgrade()) {
            had.direct.lock().remove(&key);
        }
        publish(key);
    }

    fn level(&self) -> Level {
        Level {
            weight: *self.weight.lock(),
            idle: *self.idle.lock() != 0,
            clamps: match self.parent {
                // The files are not there on the root, which has the system's.
                None => Limits::ROOT,
                Some(_) => self.clamps.lock().asked,
            },
            quota: self.own_quota_group(),
        }
    }

    /// This level plus every ancestor, leaf-first.
    fn chain(&self) -> Vec<Level> {
        let mut levels = alloc::vec![self.level()];
        let mut cur = self.parent.as_deref();
        while let Some(state) = cur {
            levels.push(state.level());
            cur = state.parent.as_deref();
        }
        levels
    }

    /// Resolve the effective scheduler config for a direct member:
    /// normalised-product weight, any-ancestor idle, the nearest quota
    /// group, which leads to those above it, and the clamps that all levels
    /// leave.
    fn effective_config(&self, key: u64) -> narf_scheduler::CgroupCpuConfig {
        let levels = self.chain();
        // 100 * Π (w/100), in fixed point to keep deep chains exact
        // enough: accumulate as a ratio over 100^depth in u128, then
        // scale once. Weights are <= 10000, so depth <= 6 stays exact;
        // deeper chains clamp through the saturating steps below.
        let mut weight: u128 = 100;
        for level in &levels {
            weight = (weight * u128::from(level.weight) + 50) / 100;
            weight = weight.clamp(1, 10_000);
        }
        narf_scheduler::CgroupCpuConfig {
            weight: weight as u32,
            idle: levels.iter().any(|l| l.idle),
            quota: levels.iter().find_map(|l| l.quota).unwrap_or(0),
            // "Tasks in [the] root task group will be restricted by system
            // defaults" (`uclamp_tg_restrict`).
            clamps: match self.parent {
                None => Limits::NONE,
                Some(_) => levels
                    .iter()
                    .rev()
                    .fold(Limits::ROOT, |above, level| level.clamps.below(above)),
            },
            key,
            tid_key: 0,
        }
    }

    /// Collect `(key, effective config)` for every direct member of
    /// this level, for one batched scheduler publication.
    fn collect_direct(&self, out: &mut Vec<(u64, narf_scheduler::CgroupCpuConfig)>) {
        let direct = super::ids_in(&self.direct);
        if direct.is_empty() {
            // The way up to the root is as long as userspace made it.
            return;
        }
        // The same for all of them but for the key.
        let config = self.effective_config(0);
        out.extend(
            direct
                .into_iter()
                .map(|key| (key, narf_scheduler::CgroupCpuConfig { key, ..config })),
        );
    }

    fn live_children(&self) -> Vec<TcbArc<CpuState>> {
        narf_lib::sync::snapshot_pre_reserved(
            || self.children.lock(),
            |children| children.len(),
            |children, live| live.extend(children.iter().filter_map(TcbWeak::upgrade)),
        )
    }

    /// A tunable changed at this level: republish the whole subtree's
    /// recomputed effective configs (last-write-wins across levels is
    /// gone — every write resolves the full chain). Another level may be
    /// written at the same time, so what was published is compared with what
    /// there is after it.
    fn reapply_subtree(&self) {
        let now = || {
            let mut updates = Vec::new();
            self.collect_direct(&mut updates);
            // The tree is as deep as userspace made it: no call per level.
            let mut below = self.live_children();
            while let Some(state) = below.pop() {
                state.collect_direct(&mut updates);
                below.extend(state.live_children());
            }
            (self.quota_links(), updates)
        };
        let mut state = now();
        loop {
            link_quota_groups(&state.0);
            if !state.1.is_empty() {
                push_configs(&state.1);
            }
            let after = now();
            // One that has left meanwhile gets what its place now allows it.
            let there: BTreeSet<u64> = after.1.iter().map(|(key, _)| *key).collect();
            for (key, _) in state.1.iter().filter(|(key, _)| !there.contains(key)) {
                publish(*key);
            }
            if !differs(&state.0, &after.0) && !differs(&state.1, &after.1) {
                break;
            }
            state = after;
        }
    }

    /// The quota group of this level, if it sets a `cpu.max`.
    fn own_quota_group(&self) -> Option<u64> {
        let quota = self.quota.lock();
        quota.map(|_| self.group.load(Ordering::Relaxed))
    }

    /// The nearest quota group from this level up, 0 for none.
    fn nearest_quota(&self) -> u64 {
        let mut level = Some(self);
        while let Some(state) = level {
            if let Some(group) = state.own_quota_group() {
                return group;
            }
            level = state.parent.as_deref();
        }
        0
    }

    /// Each quota group of this subtree with the next one above it, 0 for none.
    fn quota_links(&self) -> Vec<(u64, u64)> {
        let mut links = Vec::new();
        // The levels below `state`, each with the nearest group above it.
        let mut visit = |state: &CpuState, above: u64| -> Vec<(TcbArc<CpuState>, u64)> {
            let own = state.own_quota_group();
            if let Some(group) = own {
                links.push((group, above));
            }
            let nearest = own.unwrap_or(above);
            let children = state.live_children().into_iter();
            children.map(|child| (child, nearest)).collect()
        };
        let above = self.parent.as_deref().map_or(0, CpuState::nearest_quota);
        let mut stack = visit(self, above);
        while let Some((state, above)) = stack.pop() {
            stack.extend(visit(&state, above));
        }
        links
    }

    /// Set `cpu.max`. No member and no group is without the limits above it in
    /// between: a new group is there before anything leads to it, and one that
    /// goes is left first. Writes take turns, and nothing is locked during the look
    /// through all run queues that this ends with.
    fn set_quota(&self, quota: Option<u64>, period: u64) {
        let had = self.own_quota_group();
        if quota.is_some() {
            let burst = *self.burst.lock();
            if let Some(group) = had {
                publish_quota_group(group, quota, period, burst);
            } else {
                let group = NEXT_STATE_ID.fetch_add(1, Ordering::Relaxed);
                let above = self.parent.as_deref().map_or(0, CpuState::nearest_quota);
                publish_quota_group(group, quota, period, burst);
                link_quota_groups(&[(group, above)]);
                self.group.store(group, Ordering::Relaxed);
            }
        }
        // Whoever finds a quota here finds its group too.
        *self.period.lock() = period;
        *self.quota.lock() = quota;
        self.reapply_subtree();
        if let Some(group) = had.filter(|_| quota.is_none()) {
            publish_quota_group(group, None, 0, 0);
        }
    }

    /// The burst changed.
    fn republish_quota_group(&self) {
        if let Some(group) = self.own_quota_group() {
            let (quota, period) = (*self.quota.lock(), *self.period.lock());
            let burst = *self.burst.lock();
            publish_quota_group(group, quota, period, burst);
        }
    }
}

#[cfg(feature = "cgroup")]
fn push_configs(updates: &[(u64, narf_scheduler::CgroupCpuConfig)]) {
    narf_scheduler::apply_cgroup_cpu_batch(updates);
}

#[cfg(not(feature = "cgroup"))]
fn push_configs(_updates: &[(u64, narf_scheduler::CgroupCpuConfig)]) {}

#[cfg(feature = "cgroup")]
fn publish_quota_group(id: u64, quota: Option<u64>, period: u64, burst: u64) {
    narf_scheduler::set_cgroup_quota_group(id, quota, period, burst);
}

#[cfg(feature = "cgroup")]
fn link_quota_groups(links: &[(u64, u64)]) {
    narf_scheduler::link_cgroup_quota_groups(links);
}

#[cfg(not(feature = "cgroup"))]
fn link_quota_groups(_links: &[(u64, u64)]) {}

#[cfg(not(feature = "cgroup"))]
fn publish_quota_group(_id: u64, _quota: Option<u64>, _period: u64, _burst: u64) {}

#[cfg(feature = "cgroup")]
fn usage_usec(members: &[u64]) -> u64 {
    cycles_to_usec(narf_scheduler::cgroup_cycles_for(members))
}

#[cfg(not(feature = "cgroup"))]
fn usage_usec(_members: &[u64]) -> u64 {
    0
}

/// Linux `cgroup_force_idle_show`: the time SMT siblings were forced idle by
/// core scheduling while the tasks `members` ran.
#[cfg(feature = "cgroup")]
pub(super) fn members_forced_idle_usec(members: &[u64]) -> u64 {
    cycles_to_usec(narf_scheduler::cgroup_forced_idle_for(members))
}

#[cfg(not(feature = "cgroup"))]
pub(super) fn members_forced_idle_usec(_members: &[u64]) -> u64 {
    0
}

/// Aggregate scheduler usage for an arbitrary pid set — the data
/// source for the core base `cpu.stat` (present on cgroups where the
/// cpu controller is not enabled; see `render_cpu_stat_base`).
pub(super) fn members_usage_usec(pids: &[u64]) -> u64 {
    usage_usec(pids)
}

/// This level's `cpu.max` throttled time in µs, for the core
/// `cpu.stat.local` file (0 when the state is not a cpu state or no
/// quota is set).
pub(super) fn state_throttled_usec(state: &TcbArc<dyn ControllerState>) -> u64 {
    let Some(cpu) = state.as_any().downcast_ref::<CpuState>() else {
        return 0;
    };
    #[cfg(feature = "cgroup")]
    {
        cycles_to_usec(
            narf_scheduler::cgroup_quota_stats(cpu.group.load(Ordering::Relaxed)).throttled_cycles,
        )
    }
    #[cfg(not(feature = "cgroup"))]
    {
        let _ = cpu;
        0
    }
}

impl ControllerState for CpuState {
    fn files(&self) -> &'static [&'static str] {
        FILES
    }

    fn read(&self, file: &str) -> String {
        match file {
            "cpu.stat" => {
                let members = super::ids_in(&self.members);
                let usage = usage_usec(&members);
                let forced_idle = members_forced_idle_usec(&members);
                // user_usec/system_usec: the cooperative executor does
                // not split per-task user vs kernel cycles, so report
                // the total under usage_usec and leave the split at 0.
                // nr_periods/nr_throttled/throttled_usec and the bursts are this
                // level's real quota-group counters (zero when no
                // cpu.max is set here).
                #[cfg(feature = "cgroup")]
                let (nr_periods, nr_throttled, throttled_usec, nr_bursts, burst_usec) = {
                    let stats =
                        narf_scheduler::cgroup_quota_stats(self.group.load(Ordering::Relaxed));
                    (
                        stats.nr_periods,
                        stats.nr_throttled,
                        cycles_to_usec(stats.throttled_cycles),
                        stats.nr_bursts,
                        cycles_to_usec(stats.burst_cycles),
                    )
                };
                #[cfg(not(feature = "cgroup"))]
                let (nr_periods, nr_throttled, throttled_usec, nr_bursts, burst_usec) =
                    (0, 0, 0, 0, 0);
                format!(
                    "usage_usec {usage}\nuser_usec 0\nsystem_usec 0\ncore_sched.force_idle_usec {forced_idle}\nnr_periods {nr_periods}\nnr_throttled {nr_throttled}\nthrottled_usec {throttled_usec}\nnr_bursts {nr_bursts}\nburst_usec {burst_usec}\n"
                )
            }
            "cpu.weight" => format!("{}\n", *self.weight.lock()),
            "cpu.weight.nice" => format!("{}\n", weight_to_nice(*self.weight.lock())),
            "cpu.max" => {
                let q = self.quota.lock();
                let p = *self.period.lock();
                match *q {
                    None => format!("max {p}\n"),
                    Some(quota) => format!("{quota} {p}\n"),
                }
            }
            "cpu.max.burst" => format!("{}\n", *self.burst.lock()),
            "cpu.idle" => format!("{}\n", *self.idle.lock()),
            "cpu.uclamp.min" | "cpu.uclamp.max" => self.clamps.lock().show(file),
            _ => String::new(),
        }
    }

    fn write(&self, file: &str, buf: &[u8]) -> Result<(), FsError> {
        let text = core::str::from_utf8(buf)
            .map_err(|_| FsError::InvalidData)?
            .trim();
        match file {
            "cpu.weight" => {
                let w = text.parse::<u64>().map_err(|_| FsError::InvalidData)?;
                if !(1..=10000).contains(&w) {
                    return Err(FsError::InvalidData);
                }
                *self.weight.lock() = w;
                self.reapply_subtree();
                Ok(())
            }
            "cpu.weight.nice" => {
                let n = text.parse::<i64>().map_err(|_| FsError::InvalidData)?;
                if !(-20..=19).contains(&n) {
                    return Err(FsError::InvalidData);
                }
                *self.weight.lock() = nice_to_weight(n);
                self.reapply_subtree();
                Ok(())
            }
            "cpu.max" => {
                // "<quota|max> [period]"
                let mut parts = text.split_whitespace();
                let quota_text = parts.next().ok_or(FsError::InvalidData)?;
                let period = match parts.next() {
                    Some(period) => period.parse::<u64>().map_err(|_| FsError::InvalidData)?,
                    None => *self.period.lock(),
                };
                if parts.next().is_some() || !(1_000..=1_000_000).contains(&period) {
                    return Err(FsError::InvalidData);
                }
                let quota = if quota_text == "max" {
                    None
                } else {
                    let quota = quota_text
                        .parse::<u64>()
                        .map_err(|_| FsError::InvalidData)?;
                    let burst = *self.burst.lock();
                    if quota < 1_000 || !cfs_runtime_valid(quota, burst) {
                        return Err(FsError::InvalidData);
                    }
                    Some(quota)
                };
                // Commit only after the complete line validates.
                self.set_quota(quota, period);
                Ok(())
            }
            "cpu.max.burst" => {
                let burst = text.parse::<u64>().map_err(|_| FsError::InvalidData)?;
                let quota = *self.quota.lock();
                // `cpu_burst_write_u64`: it has to fit into nanoseconds, also
                // without a quota.
                if burst.checked_mul(1000).is_none()
                    || quota.is_some_and(|quota| !cfs_runtime_valid(quota, burst))
                {
                    return Err(FsError::InvalidData);
                }
                *self.burst.lock() = burst;
                self.republish_quota_group();
                Ok(())
            }
            "cpu.idle" => {
                let idle = text.parse::<u64>().map_err(|_| FsError::InvalidData)?;
                if idle > 1 {
                    return Err(FsError::InvalidData);
                }
                *self.idle.lock() = idle;
                self.reapply_subtree();
                Ok(())
            }
            "cpu.uclamp.min" | "cpu.uclamp.max" => {
                self.clamps.lock().store(file, text)?;
                narf_scheduler::uclamp::enable_for_group();
                self.reapply_subtree();
                Ok(())
            }
            _ => Err(FsError::ReadOnly),
        }
    }

    fn writable(&self, file: &str) -> bool {
        matches!(
            file,
            "cpu.weight"
                | "cpu.weight.nice"
                | "cpu.max"
                | "cpu.max.burst"
                | "cpu.idle"
                | "cpu.uclamp.min"
                | "cpu.uclamp.max"
        )
    }

    fn on_attach(&self, pid: u64) {
        self.members.lock().insert(pid);
        // Leaf-first chain walk: the first state to see this key is
        // its leaf and publishes the chain-resolved config; ancestors
        // (including the root at its default weight) must not
        // overwrite it.
        let leaf = { LEAF_BY_KEY.lock().get(&pid).map(|leaf| leaf.id) };
        if leaf.is_none_or(|level| level == self.id) {
            self.adopt(pid);
        }
    }

    /// The new level takes the task over from the one above that had it, if it is
    /// not at a level below this one already.
    fn on_enable(&self, id: u64) {
        self.members.lock().insert(id);
        let had = { LEAF_BY_KEY.lock().get(&id).map(|leaf| leaf.id) };
        if had.is_none_or(|level| self.is_below(level)) {
            self.adopt(id);
        }
    }

    /// The level above takes the task over, with its own limits and those of
    /// the levels above it.
    fn on_disable(&self, id: u64) {
        match &self.parent {
            Some(above) if is_leaf_of(self.id, id) => {
                self.members.lock().remove(&id);
                above.adopt(id);
            }
            _ => self.on_detach(id),
        }
    }

    /// The task has joined, and this is the nearest level that has the controller.
    /// It gives the task its settings, if another level was the last to do so.
    fn post_fork(&self, tid: u64) {
        if !is_leaf_of(self.id, tid) {
            self.adopt(tid);
        }
    }

    fn on_detach(&self, pid: u64) {
        self.members.lock().remove(&pid);
        self.direct.lock().remove(&pid);
        let was_leaf = {
            let mut leaf = LEAF_BY_KEY.lock();
            let was_leaf = leaf.get(&pid).is_some_and(|leaf| leaf.id == self.id);
            if was_leaf {
                leaf.remove(&pid);
            }
            was_leaf
        };
        // One that is moved, and still has its place, keeps what it has until the next
        // level publishes what it allows (`sched_move_task`). One that exited lost its
        // place first, and has nothing left once the outermost level has heard of it.
        // Nice/RT priority was never touched.
        if (was_leaf || self.parent.is_none()) && super::placement(pid).is_none() {
            publish(pid);
        }
    }

    fn css(&self) -> Option<&CssRef> {
        Some(&self.css)
    }

    fn as_any(&self) -> &dyn Any {
        self
    }
}

/// What `tg_set_cfs_bandwidth` asks of a quota and its burst, in µs: no more
/// than `max_cfs_runtime` together, and a burst no larger than the quota.
fn cfs_runtime_valid(quota: u64, burst: u64) -> bool {
    /// `MAX_BW`.
    const MAX_CFS_RUNTIME_US: u64 = (1 << 44) - 1;
    burst <= quota
        && quota
            .checked_add(burst)
            .is_some_and(|sum| sum <= MAX_CFS_RUNTIME_US)
}

/// cgroup-v2 `cpu.max` / `cpu.weight` / `cpu.max.burst` domains
/// (#4117 containers remainder; Linux kernel/sched/core.c
/// `cpu_max_write` + cgroup-v2.rst §CPU): `cpu.max` is
/// `$MAX $PERIOD` with MAX a microsecond quota or `max`, PERIOD
/// 1000..=1000000 µs; weight is 1..=10000 (default 100, nice mapping
/// is logarithmic); burst may not exceed the quota. The bandwidth
/// decision converts quota/period into runnable time per period so
/// the scheduler seam has exact numbers to enforce.
pub const CPU_MAX_PERIOD_MIN_US: u64 = 1_000;
pub const CPU_MAX_PERIOD_MAX_US: u64 = 1_000_000;
pub const CPU_WEIGHT_MIN: u32 = 1;
pub const CPU_WEIGHT_MAX: u32 = 10_000;
pub const CPU_WEIGHT_DEFAULT: u32 = 100;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CpuMax {
    /// Quota in µs per period; `None` is `max` (unlimited).
    pub quota_us: Option<u64>,
    pub period_us: u64,
}

impl Default for CpuMax {
    fn default() -> Self {
        Self {
            quota_us: None,
            period_us: 100_000,
        }
    }
}

/// Parse a `cpu.max` write: `max`, `MAX`, `MAX PERIOD`, or
/// `max PERIOD`. A quota of 0 is invalid in Linux (it would mean
/// never runnable); quota may exceed period (multi-CPU bandwidth).
pub fn cpu_parse_max(text: &str) -> Option<CpuMax> {
    let mut fields = text.split_whitespace();
    let first = fields.next()?;
    let quota_us = if first == "max" {
        None
    } else {
        let q: u64 = first.parse().ok()?;
        if q == 0 {
            return None;
        }
        Some(q)
    };
    let period_us = match fields.next() {
        None => 100_000,
        Some(p) => {
            let p: u64 = p.parse().ok()?;
            if !(CPU_MAX_PERIOD_MIN_US..=CPU_MAX_PERIOD_MAX_US).contains(&p) {
                return None;
            }
            p
        }
    };
    if fields.next().is_some() {
        return None;
    }
    Some(CpuMax {
        quota_us,
        period_us,
    })
}

/// Bandwidth in thousandths of one CPU (1000 = one full CPU), the
/// shape systemd's CPUQuota percentage maps onto.
pub fn cpu_bandwidth_millicpus(max: CpuMax) -> Option<u64> {
    max.quota_us
        .map(|q| q.saturating_mul(1000) / max.period_us.max(1))
}

/// Runtime left in this period given consumption, including burst
/// credit accumulated while idle (capped at `burst_us`). Negative
/// means throttled until the next period.
pub fn cpu_runtime_left_us(max: CpuMax, consumed_us: u64, burst_credit_us: u64) -> Option<i64> {
    max.quota_us.map(|q| {
        let budget = q.saturating_add(burst_credit_us) as i64;
        budget - consumed_us as i64
    })
}

/// Burst validation: `cpu.max.burst` may not exceed the quota, and
/// is meaningless (refused) when quota is `max`.
pub fn cpu_burst_valid(max: CpuMax, burst_us: u64) -> bool {
    match max.quota_us {
        Some(q) => burst_us <= q,
        None => burst_us == 0,
    }
}

/// Nice-to-weight mapping Linux uses for `cpu.weight.nice`
/// (-20..=19): weight = 100 * 1.25^(-nice), clamped to the weight
/// domain. Table-free integer form via repeated scaling.
pub fn cpu_weight_from_nice(nice: i32) -> Option<u32> {
    if !(-20..=19).contains(&nice) {
        return None;
    }
    // 100 * (5/4)^(-nice) computed in fixed point.
    let mut weight: u64 = 100 << 16;
    if nice < 0 {
        for _ in 0..-nice {
            weight = weight * 5 / 4;
        }
    } else {
        for _ in 0..nice {
            weight = weight * 4 / 5;
        }
    }
    let weight = (weight >> 16) as u32;
    Some(weight.clamp(CPU_WEIGHT_MIN, CPU_WEIGHT_MAX))
}

pub const fn cpu_weight_valid(weight: u32) -> bool {
    weight >= CPU_WEIGHT_MIN && weight <= CPU_WEIGHT_MAX
}

#[cfg(test)]
mod wave3_cgroup_cpu_max_tests {
    use super::*;

    #[test]
    fn cpu_max_parse_domain() {
        assert_eq!(
            cpu_parse_max("max 100000"),
            Some(CpuMax {
                quota_us: None,
                period_us: 100_000
            })
        );
        assert_eq!(
            cpu_parse_max("50000 100000"),
            Some(CpuMax {
                quota_us: Some(50_000),
                period_us: 100_000
            })
        );
        assert_eq!(cpu_parse_max("0 100000"), None);
        assert_eq!(cpu_parse_max("50000 999"), None);
        assert_eq!(cpu_parse_max("50000 1000001"), None);
        assert_eq!(cpu_parse_max("50000 100000 extra"), None);
        // Quota above period = more than one CPU, legal.
        assert!(cpu_parse_max("200000 100000").is_some());
    }

    #[test]
    fn bandwidth_and_runtime() {
        let half = cpu_parse_max("50000 100000").unwrap();
        assert_eq!(cpu_bandwidth_millicpus(half), Some(500));
        assert_eq!(cpu_bandwidth_millicpus(CpuMax::default()), None);
        assert_eq!(cpu_runtime_left_us(half, 30_000, 0), Some(20_000));
        assert_eq!(cpu_runtime_left_us(half, 60_000, 0), Some(-10_000));
        assert_eq!(cpu_runtime_left_us(half, 60_000, 20_000), Some(10_000));
    }

    #[test]
    fn burst_rules() {
        let half = cpu_parse_max("50000 100000").unwrap();
        assert!(cpu_burst_valid(half, 50_000));
        assert!(!cpu_burst_valid(half, 50_001));
        assert!(cpu_burst_valid(CpuMax::default(), 0));
        assert!(!cpu_burst_valid(CpuMax::default(), 1));
    }

    #[test]
    fn nice_mapping_monotonic() {
        assert_eq!(cpu_weight_from_nice(0), Some(100));
        assert!(cpu_weight_from_nice(-20).unwrap() > cpu_weight_from_nice(0).unwrap());
        assert!(cpu_weight_from_nice(19).unwrap() < 100);
        assert_eq!(cpu_weight_from_nice(20), None);
        assert!(cpu_weight_valid(10_000));
        assert!(!cpu_weight_valid(0));
    }
}
