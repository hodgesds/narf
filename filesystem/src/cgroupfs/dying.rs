// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.
// Linux references (v7.4): include/linux/cgroup-defs.h (`struct cgroup`:
// `nr_dying_descendants`, `nr_dying_subsys`), kernel/cgroup/cgroup.c
// (`cgroup_destroy_locked`, `kill_css`, `css_release_work_fn`, `cgroup_stat_show`,
// `cgroup_sk_alloc`, `cgroup_sk_clone`).

//! What is left of a cgroup that was removed, or of a controller that was turned off:
//! `nr_dying_descendants` and `nr_dying_subsys_*` of `cgroup.stat`.
//!
//! Linux counts the references to a cgroup (`cgrp->self.refcnt`) and to what each
//! controller has for it (`css->refcnt`). `rmdir` and a `-` in `cgroup.subtree_control`
//! give up the first one, and what others still hold is dying, not gone. Here [`Refs`] is
//! the cgroup in that respect and [`Css`] the controller's part, and an [`Arc`] of either
//! is a reference:
//!
//! - a cgroup has one of its own until it is removed, and one from each cgroup below it,
//!   from each of its [`Css`], from a cgroup namespace whose root it is, from each
//!   process that was in it and is not reaped, and from each socket that one of its tasks
//!   made ([`SockCgroup`]);
//! - a [`Css`] has one of its own until then ([`CssRef`]), one from that controller's in
//!   each cgroup below, one from each process that is not reaped, and for `memory` one from
//!   the sockets that are charged there.
//!
//! Pages are no such reference: what is charged to a removed cgroup is its parent's from
//! then on (`memcg_reparent_objcgs`, `hugetlb_cgroup_css_offline`). Neither is an open
//! file or directory of it.
//!
//! A last reference may go where nobody can sleep, so nothing here allocates or sleeps,
//! and there is no call for each level.

use alloc::sync::{Arc, Weak};
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use narf_lib::sync::IrqSafeSpinLock;
use narf_lib::tcb_arena::TcbArc;

use super::{drop_parents, task_cgroup, Cgroup, ControllerState, THREAD_CGROUP};

/// The controllers of the hierarchy in the order of `include/linux/cgroup_subsys.h`.
/// `perf_event` is on in every cgroup and shows in no `cgroup.controllers`.
pub(super) const SUBSYS: [&str; 10] = [
    "cpuset",
    "cpu",
    "io",
    "memory",
    "perf_event",
    "hugetlb",
    "pids",
    "rdma",
    "misc",
    "dmem",
];

/// A cgroup, as far as others keep it from being gone.
#[derive(Debug)]
pub(super) struct Refs {
    above: Option<Arc<Refs>>,
    /// `rmdir` removed it.
    removed: AtomicBool,
    /// `nr_dying_descendants`.
    descendants: AtomicU64,
    /// `nr_dying_subsys`, here and below.
    subsys: [AtomicU64; SUBSYS.len()],
}

impl Refs {
    pub(super) fn new(above: Option<Arc<Refs>>) -> Arc<Self> {
        Arc::new(Refs {
            above,
            removed: AtomicBool::new(false),
            descendants: AtomicU64::new(0),
            subsys: [const { AtomicU64::new(0) }; SUBSYS.len()],
        })
    }

    /// This one and all above it.
    fn levels(&self) -> impl Iterator<Item = &Refs> {
        core::iter::successors(Some(self), |refs| refs.above.as_deref())
    }

    /// `cgroup_destroy_locked`: it was removed, and counts above until it is gone.
    pub(super) fn removed(&self) {
        if !self.removed.swap(true, Ordering::AcqRel) {
            for above in self.levels().skip(1) {
                above.descendants.fetch_add(1, Ordering::AcqRel);
            }
        }
    }

    /// `css_release_work_fn` for the cgroup itself, once.
    fn gone(&self) {
        if self.removed.swap(false, Ordering::AcqRel) {
            for above in self.levels().skip(1) {
                above.descendants.fetch_sub(1, Ordering::AcqRel);
            }
        }
    }

    pub(super) fn dying_descendants(&self) -> u64 {
        self.descendants.load(Ordering::Acquire)
    }

    /// `nr_dying_subsys` for the controller at `subsys` of [`SUBSYS`].
    pub(super) fn dying_subsys(&self, subsys: usize) -> u64 {
        self.subsys[subsys].load(Ordering::Acquire)
    }
}

impl Drop for Refs {
    #[inline(never)]
    fn drop(&mut self) {
        self.gone();
        drop_parents(self.above.take(), |refs| {
            refs.gone();
            refs.above.take()
        });
    }
}

/// The cgroup of a socket (`struct sock_cgroup_data`), which is not gone before the socket
/// is, whatever controllers are on. A clone is `cgroup_sk_clone`.
#[derive(Clone, Debug, Default)]
pub struct SockCgroup {
    /// `None` for the root, which nobody removes.
    _refs: Option<Arc<Refs>>,
}

impl SockCgroup {
    /// `cgroup_sk_alloc`: the cgroup that thread `tid` of process `pid` is in, for a socket
    /// that it makes; the root for what no process makes.
    pub fn of_task(pid: Option<u64>, tid: u64) -> Self {
        let Some(pid) = pid else {
            return Self::default();
        };
        let own = { THREAD_CGROUP.lock().get(&tid).cloned() };
        let cgroup = own.or_else(|| task_cgroup(pid));
        Self {
            _refs: (cgroup.filter(|cgroup| !cgroup.is_root())).and_then(|cgroup| cgroup.pin()),
        }
    }
}

/// `struct cgroup_subsys_state`: a controller in a cgroup, as far as others keep it from
/// being gone.
#[derive(Debug)]
pub(super) struct Css {
    cgroup: Arc<Refs>,
    /// Its index in [`SUBSYS`].
    subsys: usize,
    /// The same controller in the cgroup above.
    above: Option<Arc<Css>>,
    /// It was turned off here, or its cgroup was removed.
    offline: AtomicBool,
}

impl Css {
    /// Its index in [`SUBSYS`].
    pub(super) fn subsys(&self) -> usize {
        self.subsys
    }

    /// `css_release_work_fn`, once.
    fn gone(&self) {
        if self.offline.swap(false, Ordering::AcqRel) {
            for level in self.cgroup.levels() {
                level.subsys[self.subsys].fetch_sub(1, Ordering::AcqRel);
            }
        }
    }
}

impl Drop for Css {
    #[inline(never)]
    fn drop(&mut self) {
        self.gone();
        drop_parents(self.above.take(), |css| {
            css.gone();
            css.above.take()
        });
    }
}

/// The reference that a [`Css`] has of its own, in the state of its controller
/// ([`ControllerState::css`]). It is empty in a state that is in no cgroup, or whose
/// cgroup was removed.
#[derive(Debug)]
pub struct CssRef {
    css: IrqSafeSpinLock<Option<Arc<Css>>>,
    /// The cgroup whose files the state has, for [`Self::notify`]. None for the root,
    /// which has no files that tell of a change.
    cgroup: IrqSafeSpinLock<Weak<Cgroup>>,
}

impl CssRef {
    pub(super) const fn new() -> Self {
        CssRef {
            css: IrqSafeSpinLock::new(None),
            cgroup: IrqSafeSpinLock::new(Weak::new()),
        }
    }

    /// The state has files in `cgroup` from now on.
    pub(super) fn bind(&self, cgroup: &Weak<Cgroup>) {
        *self.cgroup.lock() = cgroup.clone();
    }

    /// `cgroup_file_notify`: the file `name` of the state says something new. Not for a
    /// caller that holds a lock of the allocator.
    #[cfg_attr(
        not(any(
            feature = "cgroup-memory",
            feature = "cgroup-hugetlb",
            feature = "cgroup-cpuset"
        )),
        allow(dead_code)
    )]
    pub(super) fn notify(&self, name: &'static str) {
        let cgroup = { self.cgroup.lock().upgrade() };
        if let Some(cgroup) = cgroup {
            cgroup.notify_file(name);
        }
    }

    /// `init_and_link_css`: the controller `name` is on in the cgroup `cgroup` from now
    /// on, and `above` is what it has for the one above.
    pub(super) fn link(&self, name: &str, cgroup: Option<Arc<Refs>>, above: Option<Arc<Css>>) {
        let subsys = SUBSYS.iter().position(|subsys| *subsys == name);
        if let (Some(cgroup), Some(subsys)) = (cgroup, subsys) {
            let css = Arc::new(Css {
                cgroup,
                subsys,
                above,
                offline: AtomicBool::new(false),
            });
            let before = { self.css.lock().replace(css) };
            drop(before);
        }
    }

    /// One more reference.
    pub(super) fn get(&self) -> Option<Arc<Css>> {
        self.css.lock().clone()
    }

    /// `kill_css`: the controller was turned off for the cgroup, or that was removed. It
    /// counts as dying from now on, and is gone with the last reference. The one that was
    /// its own is returned.
    pub(super) fn kill(&self) -> Option<Arc<Css>> {
        // Its files are gone.
        let cgroup = { core::mem::take(&mut *self.cgroup.lock()) };
        drop(cgroup);
        let css = { self.css.lock().take() }?;
        css.offline.store(true, Ordering::Release);
        for level in css.cgroup.levels() {
            level.subsys[css.subsys].fetch_add(1, Ordering::AcqRel);
        }
        Some(css)
    }
}

/// One more reference to the [`Css`] of `state`.
pub(super) fn css_of(state: &TcbArc<dyn ControllerState>) -> Option<Arc<Css>> {
    state.css()?.get()
}

/// [`CssRef::kill`] for `state`.
pub(super) fn kill(state: &TcbArc<dyn ControllerState>) -> Option<Arc<Css>> {
    state.css()?.kill()
}
