// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.
// Linux references (v7.4): kernel/cgroup/freezer.c, include/linux/cgroup-defs.h
// (`struct cgroup_freezer_state`), kernel/cgroup/cgroup.c (`cgroup_freeze_write`,
// `cgroup_core_local_stat_show`).

//! The cgroup freezer: `cgroup.freeze`, and `frozen` in `cgroup.events`.
//!
//! A cgroup is to be frozen while `cgroup.freeze` says so there or above. Its
//! threads are told, and each goes to sleep on its own at its next return to user
//! mode. It *is* frozen once all of its threads sleep there, or are stopped or
//! traced, and every cgroup below it is frozen too: that is what `frozen` tells, and
//! its watchers hear of it at that moment.
//!
//! What this counts changes under [`CSS_SET_LOCK`], together with which tasks a
//! cgroup has. Nobody is told with it held.
//!
//! `cgroup.freeze` is written under `CGROUP_MUTEX`, so no task is moved meanwhile. It
//! does not hold back forks, as on Linux: a new thread is in its cgroup before it can
//! be found, and looks at the cgroup once it can ([`super::post_fork`]). Whoever tells
//! a thread looks again afterwards ([`tell`]), so that the last word is that of the
//! cgroup.

use alloc::sync::Arc;
use core::cell::Cell;
use core::sync::atomic::{AtomicBool, Ordering};

use narf_lib::sync::{IrqSafeSpinLock, IrqSafeSpinLockGuard};

use super::{for_each_task, placement, Cgroup, FREEZE_HOOK};
use crate::tcb_map::TcbSet;

/// Linux `css_set_lock`: which tasks a cgroup has, how many cgroups are below it, and
/// how many of both are frozen, change together. It is taken before the lock of a set
/// of tasks and the ones of the indexes.
static CSS_SET_LOCK: IrqSafeSpinLock<()> = IrqSafeSpinLock::new(());

/// [`CSS_SET_LOCK`], held.
pub(super) struct CssSets(#[allow(dead_code)] IrqSafeSpinLockGuard<'static, ()>);

pub(super) fn css_sets() -> CssSets {
    CssSets(CSS_SET_LOCK.lock())
}

/// Linux `struct cgroup_freezer_state`, `CGRP_FREEZE` and `CGRP_FROZEN`.
pub(super) struct Freezer {
    /// What `cgroup.freeze` says.
    asked: AtomicBool,
    /// It is to be frozen: `cgroup.freeze` says so here or above (`e_freeze`).
    freezing: AtomicBool,
    /// It is frozen (`CGRP_FROZEN`).
    frozen: AtomicBool,
    /// `frozen` changed, and nobody has been told.
    untold: AtomicBool,
    counts: IrqSafeSpinLock<Counts>,
}

struct Counts {
    /// The threads in the cgroup itself that sleep in the freezer, in a stop or in a
    /// trap (`nr_frozen_tasks`).
    tasks: TcbSet<u64>,
    /// Members whose main thread has exited while others go on: they count as a
    /// process still, but there is no thread that could freeze.
    gone: TcbSet<u64>,
    /// `nr_frozen_descendants`.
    descendants: u64,
    /// When it was last asked to freeze (`freeze_start_nsec`).
    since_ns: u64,
    /// How long it was asked to before that (`frozen_nsec`).
    total_ns: u64,
}

impl Freezer {
    /// Of a new cgroup below one that is `freezing`, or not. Nothing is in it, so it is
    /// frozen from the start.
    pub(super) fn new(freezing: bool) -> Self {
        Freezer {
            asked: AtomicBool::new(false),
            freezing: AtomicBool::new(freezing),
            frozen: AtomicBool::new(freezing),
            untold: AtomicBool::new(false),
            counts: IrqSafeSpinLock::new(Counts {
                tasks: TcbSet::new(),
                gone: TcbSet::new(),
                descendants: 0,
                since_ns: if freezing { now_ns() } else { 0 },
                total_ns: 0,
            }),
        }
    }

    /// `cgroup.freeze` reads this back, whatever the cgroups above say.
    pub(super) fn is_asked(&self) -> bool {
        self.asked.load(Ordering::Acquire)
    }

    pub(super) fn is_freezing(&self) -> bool {
        self.freezing.load(Ordering::Acquire)
    }

    pub(super) fn is_frozen(&self) -> bool {
        self.frozen.load(Ordering::Acquire)
    }

    /// Whether `frozen` changed since this was asked last.
    pub(super) fn take_change(&self) -> bool {
        self.untold.swap(false, Ordering::AcqRel)
    }

    /// `frozen_usec` of `cgroup.stat.local`: how long the cgroup was to be frozen.
    pub(super) fn frozen_usec(&self) -> u64 {
        let counts = self.counts.lock();
        let running = if self.is_freezing() {
            now_ns().saturating_sub(counts.since_ns)
        } else {
            0
        };
        (counts.total_ns + running) / 1000
    }

    /// Whether `pid`, a member, has no main thread any more.
    pub(super) fn is_leader_gone(&self, pid: u64) -> bool {
        self.counts.lock().gone.contains(&pid)
    }

    /// A frozen cgroup was made below this one, or removed.
    pub(super) fn count_descendant(&self, _held: &CssSets, more: bool) {
        let mut counts = self.counts.lock();
        counts.descendants = if more {
            counts.descendants + 1
        } else {
            counts.descendants.saturating_sub(1)
        };
    }
}

fn now_ns() -> u64 {
    narf_time::monotonic_ns()
}

/// `cgroup_frozen_state`.
fn frozen_state(cg: &Cgroup, counts: &Counts) -> bool {
    if !cg.freezer.is_freezing() || counts.descendants != cg.nr_descendants() {
        return false;
    }
    let members = cg.members.lock().len();
    let threads = cg.threads.lock().len();
    counts.tasks.len() + counts.gone.len() == members + threads
}

/// `cgroup_update_frozen`: look again whether `cg` is frozen, and go up as far as that
/// changes something. Returns whether there is something to tell the watchers, which the
/// caller does ([`Cgroup::notify_events`]) once it has let go of the lock.
pub(super) fn update(_held: &CssSets, cg: &Cgroup) -> bool {
    let (mut delta, mut changed) = (0_i64, false);
    let mut cur = Some(cg);
    while let Some(cg) = cur {
        let mut counts = cg.freezer.counts.lock();
        counts.descendants = counts.descendants.saturating_add_signed(delta);
        let frozen = frozen_state(cg, &counts);
        drop(counts);
        if cg.freezer.frozen.swap(frozen, Ordering::AcqRel) != frozen {
            cg.freezer.untold.store(true, Ordering::Release);
            delta += if frozen { 1 } else { -1 };
            changed = true;
        }
        if delta == 0 {
            break;
        }
        cur = cg.parent.as_deref();
    }
    changed
}

/// The part of `cgroup_freezer_migrate_task` that counts: `id` is in `dst` now, and
/// was in `src`.
pub(super) fn migrated(held: &CssSets, id: u64, src: Option<&Cgroup>, dst: &Cgroup) {
    let (mut frozen, mut gone) = (false, false);
    if let Some(src) = src {
        let mut counts = src.freezer.counts.lock();
        frozen = counts.tasks.remove(&id);
        gone = counts.gone.remove(&id);
    }
    if frozen || gone {
        let mut counts = dst.freezer.counts.lock();
        if frozen {
            counts.tasks.insert(id);
        }
        if gone {
            counts.gone.insert(id);
        }
    }
    let freezing = |cg: &Cgroup| cg.freezer.is_freezing();
    if frozen || freezing(dst) || src.is_some_and(freezing) {
        update(held, dst);
        if let Some(src) = src {
            update(held, src);
        }
    }
}

/// `id` is not in `cg` any more, since it exited (`cgroup_task_dead`).
pub(super) fn exited(held: &CssSets, id: u64, cg: &Cgroup) {
    {
        let mut counts = cg.freezer.counts.lock();
        counts.tasks.remove(&id);
        counts.gone.remove(&id);
    }
    if cg.freezer.is_freezing() {
        update(held, cg);
    }
}

/// The main thread of the process `pid` has exited (`gone`) while others go on, or
/// another thread goes on as the main thread.
pub(super) fn leader_gone(pid: u64, gone: bool) {
    let cg = {
        let held = css_sets();
        let Some(cg) = super::task_cgroup(pid) else {
            return;
        };
        {
            let mut counts = cg.freezer.counts.lock();
            if gone {
                counts.tasks.remove(&pid);
                counts.gone.insert(pid);
            } else {
                counts.gone.remove(&pid);
            }
        }
        if cg.freezer.is_freezing() {
            update(&held, &cg);
        }
        cg
    };
    cg.notify_events();
}

/// Tell the thread `tid` what its cgroup says (`cgroup_freeze_task`). It may be moved, or
/// its cgroup frozen or thawed, in the same moment, so look again until it was told the
/// last word.
pub(super) fn tell(tid: u64) {
    let wanted = || placement(tid).is_some_and(|cg| cg.freezer.is_freezing());
    let mut freeze = wanted();
    loop {
        // Copied out: the hook takes locks of its own.
        let hook = *FREEZE_HOOK.lock();
        let Some(hook) = hook else {
            return;
        };
        hook(tid, freeze);
        let now = wanted();
        if now == freeze {
            return;
        }
        freeze = now;
    }
}

/// `cgroup_enter_frozen`: the running thread `tid` is about to sleep in the cgroup
/// freezer, in a stop, in a trap, or until its vfork child lets go of its memory.
pub fn enter_frozen(tid: u64) {
    let cg = {
        let held = css_sets();
        let Some(cg) = placement(tid) else {
            return;
        };
        if !cg.freezer.counts.lock().tasks.insert(tid) {
            return;
        }
        update(&held, &cg);
        cg
    };
    cg.notify_events();
}

/// `cgroup_leave_frozen`: the running thread `tid` goes on. Unless it goes on in any case
/// (`always`), a thread whose cgroup is to be frozen counts as frozen still and is sent
/// back to sleep, so that the cgroup does not look thawed for a moment. Returns whether
/// the thread counts as frozen no more.
pub fn leave_frozen(tid: u64, always: bool) -> bool {
    let left = {
        let held = css_sets();
        let Some(cg) = placement(tid) else {
            return true;
        };
        if always || !cg.freezer.is_freezing() {
            let counted = cg.freezer.counts.lock().tasks.remove(&tid);
            if counted {
                update(&held, &cg);
            }
            Some(cg)
        } else {
            None
        }
    };
    match left {
        Some(cg) => {
            cg.notify_events();
            true
        }
        None => {
            tell(tid);
            false
        }
    }
}

/// `cgroup_do_freeze`: `cg` is to be frozen from now on, or not any more.
fn do_freeze(cg: &Cgroup, freeze: bool, now_ns: u64) {
    {
        let _held = css_sets();
        let mut counts = cg.freezer.counts.lock();
        cg.freezer.freezing.store(freeze, Ordering::Release);
        if freeze {
            counts.since_ns = now_ns;
        } else {
            counts.total_ns += now_ns.saturating_sub(counts.since_ns);
        }
    }
    // Few at a time: a new thread looks at the cgroup itself.
    for_each_task(cg, tell);
    // For a cgroup with no threads, or whose threads are all asleep already.
    let changed = {
        let held = css_sets();
        update(&held, cg)
    };
    if changed {
        cg.notify_events();
    }
}

/// `cgroup_freeze`: a write to `cgroup.freeze`, under `CGROUP_MUTEX`.
pub(super) fn freeze(cg: &Arc<Cgroup>, freeze: bool) {
    if cg.freezer.asked.swap(freeze, Ordering::AcqRel) == freeze {
        return;
    }
    let now = now_ns();
    let applied = Cell::new(false);
    // Each cgroup before the ones below it. One that stays as it is keeps those below as
    // they are.
    let changes = |cg: &Cgroup| {
        let above = (cg.parent.as_deref()).is_some_and(|parent| parent.freezer.is_freezing());
        let wanted = cg.freezer.is_asked() || above;
        if cg.freezer.is_freezing() == wanted {
            return false;
        }
        do_freeze(cg, wanted, now);
        applied.set(true);
        true
    };
    if changes(cg) {
        cg.descendants_through(changes).for_each(drop);
    }
    if !applied.get() {
        // A cgroup above decides. There is nothing to wait for, which whoever watches
        // is told.
        cg.events_changed();
    }
}
