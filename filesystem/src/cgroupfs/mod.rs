// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors

//! `CgroupFs` — Linux cgroup-v2 unified hierarchy, mounted at
//! `/sys/fs/cgroup`.
//!
//! The hierarchy is a tree of cgroups, each tracking the processes that
//! belong to it and exposing the standard v2 control-file interface.
//! Resource *controllers* (pids, memory, cpu, io, cpuset, misc, hugetlb, …)
//! register themselves at boot ([`controller::register_controller`])
//! and attach per-cgroup state when enabled via `cgroup.subtree_control`
//! — see [`controller`] and the per-controller submodules.
//!
//! With no controllers registered this degrades to the bare
//! organizational hierarchy (empty `cgroup.controllers`), which is a
//! legal v2 configuration and is all an init system needs to track
//! units.
//!
//! Linux references (GPL, citable post-relicense):
//!   `kernel/cgroup/cgroup.c`                   — core hierarchy + control files
//!   `Documentation/admin-guide/cgroup-v2.rst`  — the v2 interface contract
//!
//! # Authority model
//!
//! The cgroup tree is global kernel state. `CGROUP_ROOT` holds the
//! root; every `CgroupDir` / `CgroupAttrFile` is a *view* onto an
//! `Arc<Cgroup>`, so a `mkdir` mutating the tree is immediately visible
//! to a later `lookup_dir`. Process membership is keyed by **pid** (a
//! process lives in exactly one cgroup in v2); the `TASK_CGROUP`
//! reverse index finds a process's cgroup in O(log n) without walking
//! the tree.

pub mod controller;

#[cfg(feature = "cgroup-cpu")]
pub mod cpu;
#[cfg(feature = "cgroup-cpuset")]
pub mod cpuset;
#[cfg(feature = "cgroup-dmem")]
pub mod dmem;
mod dying;
mod freezer;
#[cfg(feature = "cgroup-hugetlb")]
pub mod hugetlb;
#[cfg(feature = "cgroup-io")]
pub mod io;
#[cfg(feature = "cgroup-memory")]
pub mod memory;
#[cfg(feature = "cgroup-memory")]
mod memory_notify;
#[cfg(feature = "cgroup-misc")]
pub mod misc;
mod notify;
mod permission;
#[cfg(feature = "cgroup-pids")]
pub mod pids;
#[cfg(feature = "cgroup-psi")]
pub mod psi;
#[cfg(feature = "cgroup-rdma")]
pub mod rdma;
pub mod root_flags;
mod threadgroup;

use crate::tcb_map::{ArenaString, TcbMap, TcbSet};
use alloc::boxed::Box;
use alloc::collections::{BTreeMap, BTreeSet};
use alloc::format;
use alloc::string::{String, ToString};
use alloc::sync::{Arc, Weak};
use alloc::vec::Vec;
use core::ops::Bound;
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use narf_lib::tcb_arena::TcbArc;
use narf_lib::tcb_arena::TcbVec;

use narf_lib::sync::{IrqSafeSpinLock, OnceLock};
use threadgroup::{rest, Attach, Change, Left};

use dying::{css_of, Css, Refs, SUBSYS};

use crate::{
    simple_xattr, DirEntry, DirOps, FileOps, FileType, FsError, FsFuture, Mode, Stat, WriteOptions,
    POLL_IN, POLL_PRI,
};

pub use controller::{register_controller, Controller, ControllerState, ForkCharge};
pub use dying::{CssRef, SockCgroup};
pub use freezer::{enter_frozen, leave_frozen};
#[doc(hidden)]
pub use permission::__test_swap_current_cred_hook;
pub use permission::{install_current_cred_hook, Credential, CurrentCredHook};

use permission::Mover;

/// Register every compiled-in resource controller. Call once at boot,
/// before cgroupfs is mounted, so the root's `cgroup.controllers`
/// advertises them. No-op for controllers whose sub-feature is off.
pub fn register_builtin_controllers() {
    #[cfg(feature = "cgroup-pids")]
    register_controller(TcbArc::new(pids::PidsController));
    #[cfg(feature = "cgroup-misc")]
    register_controller(TcbArc::new(misc::MiscController));
    #[cfg(feature = "cgroup-memory")]
    register_controller(TcbArc::new(memory::MemoryController));
    #[cfg(feature = "cgroup-cpu")]
    register_controller(TcbArc::new(cpu::CpuController));
    #[cfg(feature = "cgroup-cpuset")]
    register_controller(TcbArc::new(cpuset::CpuSetController));
    #[cfg(feature = "cgroup-io")]
    register_controller(TcbArc::new(io::IoController));
    #[cfg(feature = "cgroup-hugetlb")]
    register_controller(TcbArc::new(hugetlb::HugetlbController));
    #[cfg(feature = "cgroup-rdma")]
    register_controller(TcbArc::new(rdma::RdmaController));
    #[cfg(feature = "cgroup-dmem")]
    register_controller(TcbArc::new(dmem::DmemController));
}

// ── Cgroup type (v2 §"Threads") ─────────────────────────────────────

/// `cgroup.type` value.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum CgroupType {
    /// Normal process-granularity cgroup (the default).
    Domain,
    /// Threaded cgroup — members are individual threads.
    Threaded,
    /// Domain that anchors a threaded subtree.
    DomainThreaded,
    /// Invalid (inside a threaded subtree, not itself threaded).
    DomainInvalid,
}

/// Linux `cgrp_dfl_threaded_ss_mask`: the controllers that can follow
/// individual threads into a threaded subtree (`cpu`, `cpuset`,
/// `perf_event` and `pids` set `threaded = true`). Every other controller
/// is a domain controller and stays at the thread root.
fn is_threaded_controller(name: &str) -> bool {
    matches!(name, "cpu" | "cpuset" | "perf_event" | "pids")
}

impl CgroupType {
    fn as_str(self) -> &'static str {
        match self {
            CgroupType::Domain => "domain\n",
            CgroupType::Threaded => "threaded\n",
            CgroupType::DomainThreaded => "domain threaded\n",
            CgroupType::DomainInvalid => "domain invalid\n",
        }
    }
}

// ── The cgroup node ─────────────────────────────────────────────────

/// Monotonic inode allocator for cgroups. Each cgroup gets a unique,
/// stable id, surfaced as its `st_ino` and as the cgroup id an init reads
/// via `name_to_handle_at`. The base is high (and distinct from MemFs's)
/// so it never aliases another filesystem's inodes under NARF's single
/// `st_dev` space.
static NEXT_CGROUP_INO: core::sync::atomic::AtomicU64 =
    core::sync::atomic::AtomicU64::new(0x2000_0000);
static NEXT_CGROUP_ATTR_INO: core::sync::atomic::AtomicU64 =
    core::sync::atomic::AtomicU64::new(0x3000_0000);

/// Linux `cgroup_mutex`: one change at a time of the tree, of where tasks are and
/// of which controllers a level has. A limit of the hierarchy is compared with
/// what the `mkdir` before has counted, and a level that gets a controller has
/// the same tasks until it has taken them over. Forks and exits do not wait for
/// it, but for one with `CLONE_INTO_CGROUP`: what must not come next to them holds
/// [`Attach`] as well, which is taken after this. The settings of `cpu` and
/// `cpuset`, for which Linux has `cfs_constraints_mutex` and `cpuset_mutex`, are
/// written under it as well.
static CGROUP_MUTEX: narf_lib::mutex::Mutex<()> = narf_lib::mutex::Mutex::new(());

/// Runtime toggle for the `CGEVT` populated-transition trace (kernel cmdline
/// `cgevt_trace`, set by boot-init). Off by default. Diagnostic only: prints
/// each `cgroup.events` `populated` transition (`0->1` on the first member,
/// `1->0` when it empties), walking up ancestors, so a service whose start job
/// hangs waiting for its cgroup to settle can be pinned — did its cgroup ever
/// go `1->0`, and at which path.
static CGEVT_TRACE: AtomicBool = AtomicBool::new(false);

/// Enable the `CGEVT` populated-transition trace (see [`CGEVT_TRACE`]).
pub fn set_cgevt_trace(v: bool) {
    CGEVT_TRACE.store(v, Ordering::Relaxed);
}

/// Absolute cgroup path a pid currently belongs to (root `/` if unplaced).
/// Diagnostic helper for the USEREXIT probe so an exiting process can be
/// attributed to its service cgroup (e.g. `.../user@957.service`) regardless
/// of its comm.
pub fn cgroup_path_of(pid: u64) -> String {
    cgroup_of(pid).abs_path()
}

/// Whether the `CGEVT` trace is enabled. Reused as a lightweight runtime gate
/// for the paired userspace exit-detection diagnostics (`CGATTACH`,
/// `PIDFD-MINT`, `PIDFD-EXIT`) so they can be watched in a boot WITHOUT the
/// `syscall-trace` firehose — which is heavy enough to change the failure mode
/// of the very phase (systemd `--user` session bring-up) they diagnose.
pub fn cgevt_trace_enabled() -> bool {
    CGEVT_TRACE.load(Ordering::Relaxed)
}

fn alloc_cgroup_ino() -> u64 {
    NEXT_CGROUP_INO.fetch_add(1, Ordering::Relaxed)
}

/// One node in the cgroup-v2 hierarchy. The root has an empty `name`
/// and no parent; children are created by userspace `mkdir`.
pub struct Cgroup {
    /// Unique, stable inode / cgroup id (see [`NEXT_CGROUP_INO`]).
    ino: u64,
    /// Directory name (`""` for the root).
    name: ArenaString,
    /// Parent cgroup; `None` only for the root. Strong `Arc` — the tree
    /// is rooted in `CGROUP_ROOT` and is a DAG kept alive from the root.
    parent: Option<Arc<Cgroup>>,
    /// Distance from the root (root = 0). For `cgroup.max.depth`.
    depth: u64,
    /// Child cgroups by name.
    children: IrqSafeSpinLock<TcbMap<ArenaString, Arc<Cgroup>>>,
    /// How many cgroups are below this one (`nr_descendants`).
    nr_descendants: AtomicU64,
    /// How many of these there are: a set of member processes that is not
    /// empty, a set of threads that is not empty, a populated child
    /// (`nr_populated_csets` and `nr_populated_*_children`). A set is counted
    /// with its lock held, so this is never lower than what is there.
    nr_populated: AtomicU64,
    /// Pids of member processes (v2: a process is in exactly one cgroup).
    members: IrqSafeSpinLock<TcbSet<u64>>,
    /// Tids of member threads, for threaded cgroups.
    threads: IrqSafeSpinLock<TcbSet<u64>>,
    /// Set once `"threaded"` is written to `cgroup.type`. Linux stores the
    /// same fact as `dom_cgrp != self`; the other three types ("domain",
    /// "domain threaded", "domain invalid") are derived from the tree on
    /// every read, as `cgroup_type_show` does.
    threaded: AtomicBool,
    /// Whether it is to be frozen, and is.
    freezer: freezer::Freezer,
    /// How often `cgroup.kill` was written here or above (`cgrp->kill_seq`): a
    /// fork that began before looks at it, see [`Fork::is_killed`].
    kill_seq: AtomicU64,
    /// `rmdir` removed the cgroup (`!CSS_ONLINE`). Set once, under `children`,
    /// `members` and `threads` with all three empty; whoever adds to one of
    /// them reads it under that lock, so nothing is added from then on.
    dead: AtomicBool,
    /// `cgroup.subtree_control`: controllers enabled for *children*.
    enabled: IrqSafeSpinLock<TcbSet<&'static str>>,
    /// Per-controller state active on *this* cgroup (its name is in the
    /// parent's `enabled` set). Keyed by controller name.
    ctrl_state: IrqSafeSpinLock<TcbMap<&'static str, TcbArc<dyn ControllerState>>>,
    /// The reference that keeps the cgroup from being gone, until it is removed.
    refs: IrqSafeSpinLock<Option<Arc<Refs>>>,
    /// What `perf_event` has for the cgroup, which has no state here.
    perf_event: CssRef,
    /// `cgroup.max.depth` / `cgroup.max.descendants` (`None` = "max").
    max_depth: IrqSafeSpinLock<Option<u64>>,
    max_descendants: IrqSafeSpinLock<Option<u64>>,
    /// `cgroup.pressure`: PSI accounting enabled for this cgroup
    /// (Linux 6.1+; default on). NARF's PSI is scaffold-zeroes, so this
    /// is a stored toggle only — kept so systemd's
    /// `MemoryPressureWatch=` probe writes round-trip.
    #[cfg(feature = "cgroup-psi")]
    psi_enabled: AtomicBool,
    /// Its pressure group (the system's for the root).
    #[cfg(feature = "cgroup-psi")]
    psi: narf_lib::tcb_arena::TcbArc<narf_scheduler::psi::PsiGroup>,
    /// This cgroup, for a change of a file that its watchers are told of later.
    me: Weak<Cgroup>,
    /// The files that tell whoever watches them of a change, by name: `cgroup.events`,
    /// and those of controllers. An open one (`CgroupAttrFile`) captures the generation
    /// and reports `POLLPRI` from `poll_readiness` while the live one is ahead of what
    /// that fd last read — the edge `kernfs_notify` systemd waits on to detect an emptied
    /// (or frozen) cgroup. The generation is per-open state
    /// (`kernfs_open_file::event`); the wake is [`Self::events_wait`].
    event_files: IrqSafeSpinLock<TcbMap<&'static str, notify::EventFile>>,
    /// `kernfs_open_node::poll`: the wait queue that the pollers of
    /// `event_files` sleep on.
    events_wait: narf_lib::readiness::WaitQueue,
    /// Last-published `populated` bit, to detect transitions.
    last_populated: AtomicBool,
    /// POSIX owner of this cgroup's DIRECTORY (`st_uid`/`st_gid`).
    ///
    /// Linux keeps ownership on the kernfs node: `cgroup_mkdir` stamps the
    /// creating process's ids and `cgroup_kn_set_ugid` applies later
    /// chowns. Ownership is load-bearing for DELEGATION — systemd's
    /// `cg_set_access()` chowns a user's subtree to that uid so the
    /// unprivileged `systemd --user` can manage its own cgroups. Without
    /// it `user@UID.service` dies with 219/EXIT_CGROUP and no user session
    /// exists at all.
    owner: IrqSafeSpinLock<(u32, u32)>,
    /// Per-attribute-file owners, keyed by the file's inode.
    ///
    /// Not folded into `owner`: `cg_set_access()` chowns the directory and
    /// then `cgroup.procs` / `cgroup.subtree_control` / `cgroup.threads`
    /// INDIVIDUALLY, and Linux tracks each kernfs node separately, so a
    /// per-file entry is required rather than one owner for the whole
    /// cgroup. Absent entry = [`Self::creator`].
    file_owners: IrqSafeSpinLock<TcbMap<u64, (u32, u32)>>,
    /// Who made the cgroup: `cgroup_add_file` gives them its interface files.
    /// Those of a controller that is enabled later have an entry in
    /// `file_owners` instead ([`Self::add_files`]).
    creator: (u32, u32),
    /// The inode numbers of the interface files, by name. Lookup makes fresh
    /// `FileOps` objects, so what keeps a number the same across path walks is
    /// here; it goes with the cgroup.
    attr_inos: IrqSafeSpinLock<TcbMap<&'static str, u64>>,
    /// Directory permission bits (kernfs default 0755).
    mode: IrqSafeSpinLock<u16>,
    /// Per-attribute-file permission bits, keyed by the file's inode.
    ///
    /// Required for the same reason as `file_owners`, and for a subtler one:
    /// systemd adjusts a delegated subtree with `fchmod_and_chown()`, which
    /// CHMODS FIRST and reports any failure as "Failed to adjust ownership
    /// of '<path>': Operation not supported". With `FileOps::set_perms`
    /// left at its `Unsupported` default the chmod rejected, the chown was
    /// never even reached, and the message named ownership — which is why
    /// fixing `set_owners` alone did not clear it. Absent entry = the
    /// kind-derived default from `stat()`.
    file_modes: IrqSafeSpinLock<TcbMap<u64, u16>>,
    /// The extended attributes of the directory and of its files, by inode
    /// (`kernfs_iattrs::xattrs`). They go with the cgroup.
    xattrs: IrqSafeSpinLock<TcbMap<u64, simple_xattr::Attrs>>,
    /// `cgroup->bpf`: per-attach-type state that another subsystem hangs on
    /// this cgroup (BPF cgroup programs). Opaque here because cgroupfs sits
    /// below the BPF crate; dropped with the cgroup, as Linux's
    /// `cgroup_bpf_release` detaches a freed cgroup's programs.
    attachments: IrqSafeSpinLock<TcbMap<u32, CgroupAttachment>>,
}

/// One entry of [`Cgroup`]'s attachment table. See [`Cgroup::attachment`].
pub type CgroupAttachment = Arc<dyn core::any::Any + Send + Sync>;

impl core::fmt::Debug for Cgroup {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Cgroup")
            .field("name", &self.name)
            .field("depth", &self.depth)
            .field("is_root", &self.is_root())
            .finish_non_exhaustive()
    }
}

/// Let go of `first` and, where that was the last reference to it, of what is
/// above it: `parent` takes the reference that each one holds. One after the
/// other, since a hierarchy is as deep as userspace made it.
///
/// Out of line like the drops that call it: each level's own drop comes back here
/// once, with no parent, and the stack-frame gate takes no function that calls
/// itself.
#[inline(never)]
fn drop_parents<T>(first: Option<Arc<T>>, mut parent: impl FnMut(&mut T) -> Option<Arc<T>>) {
    let mut next = first;
    while let Some(mut last) = next.and_then(Arc::into_inner) {
        next = parent(&mut last);
    }
}

/// [`drop_parents`] for arena-held parents (controller states).
pub(super) fn drop_parents_tcb<T>(
    first: Option<TcbArc<T>>,
    mut parent: impl FnMut(&mut T) -> Option<TcbArc<T>>,
) {
    let mut next = first;
    while let Some(mut last) = next.and_then(TcbArc::into_inner) {
        next = parent(&mut last);
    }
}

impl Drop for Cgroup {
    #[inline(never)]
    fn drop(&mut self) {
        drop_parents(self.parent.take(), |cg| cg.parent.take());
    }
}

impl Cgroup {
    fn new_root() -> Arc<Self> {
        Arc::new_cyclic(|me| Cgroup {
            ino: alloc_cgroup_ino(),
            name: ArenaString::new(),
            parent: None,
            depth: 0,
            children: IrqSafeSpinLock::new(TcbMap::new()),
            nr_descendants: AtomicU64::new(0),
            nr_populated: AtomicU64::new(0),
            members: IrqSafeSpinLock::new(TcbSet::new()),
            threads: IrqSafeSpinLock::new(TcbSet::new()),
            threaded: AtomicBool::new(false),
            freezer: freezer::Freezer::new(false),
            kill_seq: AtomicU64::new(0),
            dead: AtomicBool::new(false),
            enabled: IrqSafeSpinLock::new(TcbSet::new()),
            ctrl_state: IrqSafeSpinLock::new(TcbMap::new()),
            refs: IrqSafeSpinLock::new(Some(Refs::new(None))),
            perf_event: CssRef::new(),
            max_depth: IrqSafeSpinLock::new(None),
            max_descendants: IrqSafeSpinLock::new(None),
            #[cfg(feature = "cgroup-psi")]
            psi_enabled: AtomicBool::new(true),
            #[cfg(feature = "cgroup-psi")]
            psi: psi::new_group(true),
            me: me.clone(),
            event_files: IrqSafeSpinLock::new(TcbMap::new()),
            events_wait: narf_lib::readiness::WaitQueue::new(),
            last_populated: AtomicBool::new(false),
            owner: IrqSafeSpinLock::new((0, 0)),
            file_owners: IrqSafeSpinLock::new(TcbMap::new()),
            creator: (0, 0),
            attr_inos: IrqSafeSpinLock::new(TcbMap::new()),
            mode: IrqSafeSpinLock::new(0o755),
            file_modes: IrqSafeSpinLock::new(TcbMap::new()),
            xattrs: IrqSafeSpinLock::new(TcbMap::new()),
            attachments: IrqSafeSpinLock::new(TcbMap::new()),
        })
    }

    fn new_child(name: String, parent: Arc<Cgroup>, creator: (u32, u32)) -> Arc<Self> {
        let depth = parent.depth + 1;
        // The child's active controllers = the parent's enabled set.
        // Build each child state, linking to the parent cgroup's state
        // for the same controller (for value inheritance) when present.
        let mut state = TcbMap::new();
        let refs = Refs::new(parent.pin());
        let enabled: Vec<_> = parent.enabled.lock().iter().copied().collect();
        for cname in enabled {
            if let Some(ctrl) = controller::find(cname) {
                let parent_cs = { parent.ctrl_state.lock().get(cname).cloned() };
                let above = parent_cs.as_ref().and_then(css_of);
                let own = ctrl.new_state(parent_cs);
                if let Some(css) = own.css() {
                    css.link(cname, Some(refs.clone()), above);
                }
                state.insert(cname, own);
            }
        }
        let perf_event = CssRef::new();
        perf_event.link("perf_event", Some(refs.clone()), parent.perf_event.get());
        let freezer = freezer::Freezer::new(parent.freezer.is_freezing());
        let cgroup = Arc::new_cyclic(|me| Cgroup {
            ino: alloc_cgroup_ino(),
            name: ArenaString::copy_from_str(&name),
            parent: Some(parent),
            depth,
            children: IrqSafeSpinLock::new(TcbMap::new()),
            nr_descendants: AtomicU64::new(0),
            nr_populated: AtomicU64::new(0),
            members: IrqSafeSpinLock::new(TcbSet::new()),
            threads: IrqSafeSpinLock::new(TcbSet::new()),
            threaded: AtomicBool::new(false),
            freezer,
            kill_seq: AtomicU64::new(0),
            dead: AtomicBool::new(false),
            enabled: IrqSafeSpinLock::new(TcbSet::new()),
            ctrl_state: IrqSafeSpinLock::new(state),
            refs: IrqSafeSpinLock::new(Some(refs)),
            perf_event,
            max_depth: IrqSafeSpinLock::new(None),
            max_descendants: IrqSafeSpinLock::new(None),
            #[cfg(feature = "cgroup-psi")]
            psi_enabled: AtomicBool::new(true),
            #[cfg(feature = "cgroup-psi")]
            psi: psi::new_group(false),
            me: me.clone(),
            event_files: IrqSafeSpinLock::new(TcbMap::new()),
            events_wait: narf_lib::readiness::WaitQueue::new(),
            last_populated: AtomicBool::new(false),
            owner: IrqSafeSpinLock::new(creator),
            file_owners: IrqSafeSpinLock::new(TcbMap::new()),
            creator,
            attr_inos: IrqSafeSpinLock::new(TcbMap::new()),
            mode: IrqSafeSpinLock::new(0o755),
            file_modes: IrqSafeSpinLock::new(TcbMap::new()),
            xattrs: IrqSafeSpinLock::new(TcbMap::new()),
            attachments: IrqSafeSpinLock::new(TcbMap::new()),
        });
        for (_, state) in snapshot_ctrl_states(&cgroup) {
            if let Some(css) = state.css() {
                css.bind(&cgroup.me);
            }
        }
        cgroup
    }

    #[inline]
    fn is_root(&self) -> bool {
        self.parent.is_none()
    }

    /// The cgroup id: its stable inode number, which is what Linux reports
    /// as `cgroup_id()` and `bpf_link_info.cgroup.cgroup_id`.
    pub fn cgroup_id(&self) -> u64 {
        self.ino
    }

    /// Whether the cgroup is still in the hierarchy: `rmdir` has not removed
    /// it (`!cgroup_is_dead`).
    pub fn is_online(&self) -> bool {
        !self.dead.load(Ordering::Acquire)
    }

    /// `cgroup_tryget`: a reference that keeps the cgroup from being gone. `None` once it
    /// was removed.
    fn pin(&self) -> Option<Arc<Refs>> {
        self.refs.lock().clone()
    }

    /// The part of `cgroup_destroy_locked` that is left once nobody finds the cgroup any
    /// more: its controllers go, and it gives up its own reference.
    fn destroy(&self) {
        let states = mutate_ctrl_state(self, core::mem::take);
        for (name, state) in states {
            go_offline(name, &state);
        }
        drop(self.perf_event.kill());
        let refs = { self.refs.lock().take() };
        if let Some(refs) = refs {
            refs.removed();
        }
    }

    /// The inode number of the interface file `name`.
    fn attr_ino(&self, name: &'static str) -> u64 {
        *self.attr_inos.lock().get_or_insert_with(name, || {
            NEXT_CGROUP_ATTR_INO.fetch_add(1, Ordering::Relaxed)
        })
    }

    /// The owner of the interface file whose inode is `ino`: who it was last
    /// given to, or who made the cgroup (`cgroup_kn_set_ugid`). That lets an
    /// unprivileged `systemd --user` write the `cgroup.procs` of the cgroups
    /// it makes. It does not follow the directory: a cgroup is delegated with
    /// a chown of the directory and of `cgroup.procs`, `cgroup.threads` and
    /// `cgroup.subtree_control`, and its limits stay with who set them.
    fn attr_owners(&self, ino: u64) -> (u32, u32) {
        let given = self.file_owners.lock().get(&ino).copied();
        given.unwrap_or(self.creator)
    }

    /// `css_populate_dir`: the interface files `files` of a controller that
    /// `maker` enables on the cgroup are new ones, and belong to `maker`.
    fn add_files(&self, files: &[&'static str], maker: (u32, u32)) {
        // `cpu.stat` is there without the controller too.
        for &name in files.iter().filter(|&&name| name != "cpu.stat") {
            let ino = NEXT_CGROUP_ATTR_INO.fetch_add(1, Ordering::Relaxed);
            let old = self.attr_inos.lock().insert(name, ino);
            if let Some(old) = old {
                self.file_owners.lock().remove(&old);
                self.file_modes.lock().remove(&old);
                self.xattrs.lock().remove(&old);
            }
            self.file_owners.lock().insert(ino, maker);
        }
    }

    /// `kernfs_xattr_set`, for the directory or file whose inode is `ino`.
    fn set_xattr(&self, ino: u64, name: &str, value: &[u8], flags: u32) -> Result<(), FsError> {
        let value = value.to_vec();
        let mut xattrs = self.xattrs.lock();
        let old = simple_xattr::set(xattrs.get_or_insert_default(ino), name, value, flags)?;
        drop(xattrs);
        drop(old);
        Ok(())
    }

    /// `kernfs_xattr_get`.
    fn xattr(&self, ino: u64, name: &str) -> Result<Vec<u8>, FsError> {
        // Up to 64 KiB (`XATTR_SIZE_MAX`).
        let mut value = Vec::new();
        let xattrs = narf_lib::sync::lock_with_room(
            || self.xattrs.lock(),
            &mut value,
            |xattrs| {
                let attrs = xattrs.get(&ino);
                attrs
                    .and_then(|attrs| attrs.get(name))
                    .map_or(0, |v| v.len())
            },
        );
        let held = xattrs.get(&ino).and_then(|attrs| attrs.get(name));
        value.extend_from_slice(held.ok_or(FsError::NotFound)?);
        drop(xattrs);
        Ok(value)
    }

    /// `kernfs_iop_listxattr`.
    fn xattr_names(&self, ino: u64) -> Vec<u8> {
        let xattrs = self.xattrs.lock();
        xattrs
            .get(&ino)
            .map(simple_xattr::names)
            .unwrap_or_default()
    }

    fn remove_xattr(&self, ino: u64, name: &str) -> Result<(), FsError> {
        let mut xattrs = self.xattrs.lock();
        let old = xattrs.get_mut(&ino).and_then(|attrs| attrs.remove(name));
        drop(xattrs);
        old.map(drop).ok_or(FsError::NotFound)
    }

    /// The parent cgroup, `None` for the root.
    pub fn parent_cgroup(&self) -> Option<&Arc<Cgroup>> {
        self.parent.as_ref()
    }

    /// The attachment stored under `key`, if any.
    pub fn attachment(&self, key: u32) -> Option<CgroupAttachment> {
        self.attachments.lock().get(&key).cloned()
    }

    /// Store (`Some`) or clear (`None`) the attachment under `key`. Callers
    /// serialise their own read-modify-write cycles.
    pub fn set_attachment(&self, key: u32, value: Option<CgroupAttachment>) {
        let old = {
            let mut table = self.attachments.lock();
            match value {
                Some(v) => table.insert(key, v),
                None => table.remove(&key),
            }
        };
        // Drop the previous value outside the lock: it may hold the last
        // reference to programs whose teardown takes other locks.
        drop(old);
    }

    /// Every cgroup below this one, parents before children and siblings in
    /// name order, as `css_for_each_descendant_pre` goes. The tree is as deep
    /// as userspace made it, so the walk keeps its own stack, and no lock is
    /// held between two steps.
    fn descendants(&self) -> impl Iterator<Item = Arc<Cgroup>> {
        self.descendants_through(|_| true)
    }

    /// [`Self::descendants`], leaving out each cgroup that `enter` refuses and
    /// all that is below it (`css_rightmost_descendant`).
    fn descendants_through(
        &self,
        enter: impl Fn(&Cgroup) -> bool,
    ) -> impl Iterator<Item = Arc<Cgroup>> {
        let mut stack = self.children_last_first();
        core::iter::from_fn(move || loop {
            let cg = stack.pop()?;
            if enter(&cg) {
                stack.append(&mut cg.children_last_first());
                return Some(cg);
            }
        })
    }

    /// Its children, for a walk that takes them from the end. Room for them is
    /// allocated with the lock free: there is no limit on how many a cgroup has.
    fn children_last_first(&self) -> Vec<Arc<Cgroup>> {
        narf_lib::sync::snapshot_pre_reserved(
            || self.children.lock(),
            |children| children.len(),
            |children, listed| {
                listed.extend(children.values().rev().cloned());
            },
        )
    }

    /// Linux `cgroup_is_populated`: this cgroup or any descendant has a member
    /// process or thread.
    fn populated(&self) -> bool {
        self.nr_populated.load(Ordering::Acquire) != 0
    }

    /// Linux `cgroup_update_populated`: `members` or `threads` of this cgroup
    /// has its first id now (`more`), or has lost its last one. Goes up as far
    /// as that changes whether a level is populated.
    fn update_populated(&self, more: bool) {
        let mut cur = Some(self);
        while let Some(cg) = cur {
            let changed = if more {
                cg.nr_populated.fetch_add(1, Ordering::AcqRel) == 0
            } else {
                cg.nr_populated.fetch_sub(1, Ordering::AcqRel) == 1
            };
            if !changed {
                break;
            }
            cur = cg.parent.as_deref();
        }
    }

    /// Take `id` out of `ids`, which is this cgroup's `members` or `threads`.
    fn forget(&self, ids: &IrqSafeSpinLock<TcbSet<u64>>, id: u64) {
        let css_sets = freezer::css_sets();
        {
            let mut ids = ids.lock();
            if ids.remove(&id) && ids.is_empty() {
                self.update_populated(false);
            }
        }
        freezer::exited(&css_sets, id, self);
    }

    /// Linux `cgroup_is_threaded`.
    fn is_threaded(&self) -> bool {
        self.threaded.load(Ordering::Acquire)
    }

    /// Linux `cgroup_is_mixable`: only the root may hold processes next to
    /// both domain and threaded children.
    fn is_mixable(&self) -> bool {
        self.is_root()
    }

    /// Linux `cgroup_has_tasks`: a process or thread sits in this cgroup
    /// itself (descendants do not count).
    fn has_tasks(&self) -> bool {
        !self.members.lock().is_empty() || !self.threads.lock().is_empty()
    }

    /// Linux `cgroup_is_thread_root`: a domain that anchors a threaded
    /// subtree, either because it has threaded children or because it
    /// holds tasks while distributing threaded controllers.
    fn is_thread_root(&self) -> bool {
        if self.is_threaded() {
            return false;
        }
        if self.children.lock().values().any(|c| c.is_threaded()) {
            return true;
        }
        self.has_tasks()
            && self
                .enabled
                .lock()
                .iter()
                .any(|name| is_threaded_controller(name))
    }

    /// Linux `cgroup_is_valid_domain`: a domain that can host resources.
    /// A cgroup below a threaded cgroup, or below a non-root thread root,
    /// is "domain invalid".
    fn is_valid_domain(&self) -> bool {
        if self.is_threaded() {
            return false;
        }
        let mut cur = self.parent.as_deref();
        while let Some(c) = cur {
            if !c.is_mixable() && c.is_thread_root() {
                return false;
            }
            if c.is_threaded() {
                return false;
            }
            cur = c.parent.as_deref();
        }
        true
    }

    /// Linux `cgroup_can_be_thread_root`: may this domain grow a threaded
    /// subtree? Not with populated domain children or domain controllers
    /// in its `subtree_control`; the root always may.
    fn can_be_thread_root(&self) -> bool {
        if self.is_mixable() {
            return true;
        }
        if self.is_threaded() {
            return false;
        }
        if self
            .children
            .lock()
            .values()
            .any(|c| !c.is_threaded() && c.populated())
        {
            return false;
        }
        !self
            .enabled
            .lock()
            .iter()
            .any(|name| !is_threaded_controller(name))
    }

    /// `cgroup.type` as Linux's `cgroup_type_show` derives it.
    fn cgroup_type(&self) -> CgroupType {
        if self.is_threaded() {
            CgroupType::Threaded
        } else if !self.is_valid_domain() {
            CgroupType::DomainInvalid
        } else if self.is_thread_root() {
            CgroupType::DomainThreaded
        } else {
            CgroupType::Domain
        }
    }

    /// Number of descendant cgroups (not counting self).
    fn nr_descendants(&self) -> u64 {
        self.nr_descendants.load(Ordering::Acquire)
    }

    /// `child` of this cgroup is made (`more`) or removed: count it here and at
    /// every level above, and where frozen ones are counted if it is one.
    fn count_descendant(&self, child: &Cgroup, more: bool) {
        let css_sets = freezer::css_sets();
        let frozen = child.freezer.is_frozen();
        let mut cur = Some(self);
        while let Some(cg) = cur {
            if more {
                cg.nr_descendants.fetch_add(1, Ordering::AcqRel);
            } else {
                cg.nr_descendants.fetch_sub(1, Ordering::AcqRel);
            }
            if frozen {
                cg.freezer.count_descendant(&css_sets, more);
            }
            cur = cg.parent.as_deref();
        }
    }

    /// Controllers available to *this* cgroup (its `cgroup.controllers`):
    /// the root sees every registered controller; a child sees its
    /// parent's `subtree_control` set.
    fn available_controllers(&self) -> Vec<&'static str> {
        match &self.parent {
            None => {
                let mut v: Vec<&'static str> =
                    controller::registered().iter().map(|c| c.name()).collect();
                v.sort_unstable();
                v
            }
            Some(p) => {
                // Linux `cgroup_control`: a threaded cgroup sees only the
                // threaded controllers of its parent's subtree_control.
                let threaded = self.is_threaded();
                let mut v: Vec<&'static str> = p
                    .enabled
                    .lock()
                    .iter()
                    .copied()
                    .filter(|name| !threaded || is_threaded_controller(name))
                    .collect();
                v.sort_unstable();
                v
            }
        }
    }

    /// Absolute path of this cgroup's directory under `/sys/fs/cgroup`.
    fn abs_path(&self) -> String {
        let mut parts: alloc::vec::Vec<&str> = alloc::vec::Vec::new();
        let mut cur = Some(self);
        while let Some(c) = cur {
            if !c.name.is_empty() {
                parts.push(c.name.as_str());
            }
            cur = c.parent.as_deref();
        }
        let mut path = String::from("/sys/fs/cgroup");
        for seg in parts.iter().rev() {
            path.push('/');
            path.push_str(seg);
        }
        path
    }

    /// Re-publish `populated` and `frozen`, and signal `cgroup.events` watchers
    /// if one of them transitioned, then walk up so an ancestor watching
    /// `events` also signals when a descendant empties or freezes.
    fn notify_events(&self) {
        let mut cur = Some(self);
        while let Some(cg) = cur {
            cg.publish_events();
            cur = cg.parent.as_deref();
        }
    }

    /// `kernfs_notify` for inotify: the kernel changed what the file `name` of this
    /// cgroup says. Told by inode, which is one in every mount of the hierarchy.
    fn file_changed(&self, name: &'static str) {
        crate::notify_modify(&crate::ModifiedFile {
            inodes: crate::shared_inodes::CGROUP2,
            dir: self.ino,
            ino: self.attr_ino(name),
            name,
        });
    }

    /// [`Self::notify_file`] for `cgroup.events`.
    fn events_changed(&self) {
        self.notify_file("cgroup.events");
    }

    /// [`Self::notify_events`] for this cgroup alone.
    fn publish_events(&self) {
        let now = self.populated();
        let was = self.last_populated.swap(now, Ordering::AcqRel);
        if self.freezer.take_change() || now != was {
            // POLLPRI alone is NOT enough: systemd never polls this
            // file. It registers
            //   inotify_add_watch(fd, "<cgroup>/cgroup.events", IN_MODIFY)
            // (systemd src/core/cgroup.c) and re-reads `populated` from
            // unit_check_cgroup_events() when that fires.
            //
            // Every other IN_MODIFY in NARF originates on a userspace write
            // path (sys_write/sys_truncate → notify_modify_*), but this
            // transition is kernel-side — a task entering or leaving the
            // cgroup — so nothing on the write path ever runs and systemd
            // was never told.
            //
            // Consequence, measured: a Type=forking service's start job
            // never completes, because systemd is waiting to observe the
            // cgroup settle. plasma-kcminit.service stuck in `start
            // running` with no process alive, holding 20 other Plasma jobs
            // in `waiting` — kwin composited an empty scene and KDE showed
            // a black screen. Affects ANY Type=forking unit, not just KDE.
            //
            // Fired for ancestors too (this walks up), because systemd
            // watches each cgroup directory it manages, not just the leaf.
            self.events_changed();
            if now != was && CGEVT_TRACE.load(Ordering::Relaxed) {
                use core::fmt::Write as _;
                let _ = writeln!(
                    narf_console::Writer,
                    "CGEVT {} populated {}->{}",
                    self.abs_path(),
                    was as u8,
                    now as u8
                );
            }
        }
    }
}

// ── Global tree + reverse index ─────────────────────────────────────

static CGROUP_ROOT: OnceLock<Arc<Cgroup>> = OnceLock::new();

/// pid → its cgroup. Absent ⇒ implicitly the root cgroup.
static TASK_CGROUP: IrqSafeSpinLock<TcbMap<u64, Arc<Cgroup>>> = IrqSafeSpinLock::new(TcbMap::new());

/// Linux TID -> cgroup override for members of a threaded subtree. Absent
/// means the thread uses its process's `TASK_CGROUP` membership.
static THREAD_CGROUP: IrqSafeSpinLock<TcbMap<u64, Arc<Cgroup>>> =
    IrqSafeSpinLock::new(TcbMap::new());

/// Linux TID -> outer TGID for threads recorded in `THREAD_CGROUP`.
/// Kept outside `THREAD_CGROUP` (and never locked together with it) so
/// whole-process exit (`task_exited`) and domain migration (`place`) can
/// sweep or migrate all sibling threads belonging to a tgid.
static THREADS: IrqSafeSpinLock<Threads> = IrqSafeSpinLock::new(Threads {
    process: TcbMap::new(),
    by_process: TcbSet::new(),
});

struct Threads {
    /// The process of each thread.
    process: TcbMap<u64, u64>,
    /// The same as (process, thread), so that those of one process are found
    /// without a look at the others.
    by_process: TcbSet<(u64, u64)>,
}

/// The process of the thread `tid`, if it is recorded as one that is not a leader.
fn process_of_thread(tid: u64) -> Option<u64> {
    THREADS.lock().process.get(&tid).copied()
}

/// The thread `tid` belongs to the process `tgid`.
fn record_thread(tid: u64, tgid: u64) {
    let mut threads = THREADS.lock();
    if let Some(before) = threads.process.insert(tid, tgid) {
        threads.by_process.remove(&(before, tid));
    }
    threads.by_process.insert((tgid, tid));
}

fn forget_process_of(tid: u64) {
    let mut threads = THREADS.lock();
    if let Some(tgid) = threads.process.remove(&tid) {
        threads.by_process.remove(&(tgid, tid));
    }
}

/// The recorded thread of `tgid` with the lowest tid above `after`.
fn next_thread(tgid: u64, after: u64) -> Option<u64> {
    let threads = THREADS.lock();
    let above = (
        Bound::Excluded((tgid, after)),
        Bound::Included((tgid, u64::MAX)),
    );
    let next = threads.by_process.range(above).next();
    next.map(|&(_, tid)| tid)
}

/// How many tasks are gone through before others may have the CPU.
const STEP: usize = 32;

/// `css_task_iter`: `f` for every thread that is in `cg` itself, its member processes'
/// leaders and the non-leader threads placed in it. Threads of a member process that
/// sit elsewhere (a threaded subtree) are not here; threads of a process whose leader
/// sits elsewhere but who were placed here are. One that enters or leaves meanwhile may
/// be missed. Lets others run after every [`STEP`] of them.
fn for_each_task(cg: &Cgroup, mut f: impl FnMut(u64)) {
    for_each_id(&cg.members, &mut f);
    for_each_id(&cg.threads, &mut f);
}

fn for_each_id(ids: &IrqSafeSpinLock<TcbSet<u64>>, mut f: impl FnMut(u64)) {
    // No task has the id 0.
    let mut last = 0;
    loop {
        let mut step = [0; STEP];
        let count = {
            let ids = ids.lock();
            let above = ids.range((Bound::Excluded(last), Bound::Unbounded));
            let filled = step.iter_mut().zip(above);
            filled.fold(0, |count, (slot, &id)| {
                *slot = id;
                count + 1
            })
        };
        for &id in &step[..count] {
            f(id);
        }
        if count < STEP {
            return;
        }
        last = step[STEP - 1];
        rest();
    }
}

/// [`for_each_task`] for `top` and all that is below it.
fn for_each_task_below(top: &Arc<Cgroup>, mut f: impl FnMut(u64)) {
    for_each_task(top, &mut f);
    for below in top.descendants() {
        for_each_task(&below, &mut f);
    }
}

/// Mutate the reverse index without recursively charging allocations made by
/// the map itself. The charge hook resolves a pid through `TASK_CGROUP`, so a
/// arena-map buffer allocation/free while this lock is held must be treated as
/// kernel cgroup metadata rather than charged to the current task.
fn mutate_task_cgroup<R>(f: impl FnOnce(&mut TcbMap<u64, Arc<Cgroup>>) -> R) -> R {
    let mut membership = TASK_CGROUP.lock();
    #[cfg(feature = "cgroup-memory")]
    let _charge_bypass = memory::bypass_charge();
    let done = f(&mut membership);
    #[cfg(feature = "cgroup-memory")]
    narf_memory::kmem::tasks_moved();
    done
}

/// What is placed: a process, by its leader, or another thread of one.
#[derive(Clone, Copy)]
enum Placed {
    Process,
    Thread,
}

/// Why a task was not moved.
enum NotMoved {
    /// It is not in the cgroup it was to be moved from.
    Elsewhere,
    Refused(FsError),
}

impl From<FsError> for NotMoved {
    fn from(error: FsError) -> Self {
        NotMoved::Refused(error)
    }
}

impl Placed {
    /// Those of them in `cg`.
    fn ids(self, cg: &Cgroup) -> &IrqSafeSpinLock<TcbSet<u64>> {
        match self {
            Placed::Process => &cg.members,
            Placed::Thread => &cg.threads,
        }
    }

    fn with_index<R>(self, f: impl FnOnce(&mut TcbMap<u64, Arc<Cgroup>>) -> R) -> R {
        match self {
            Placed::Process => mutate_task_cgroup(f),
            Placed::Thread => f(&mut THREAD_CGROUP.lock()),
        }
    }

    /// Finish the move of `id` from `prev` (`None` if it had no placement of
    /// its own) to `dst`, which is charged for it already. If `dst` was
    /// removed, or `id` is not in `prev` any more, the charge goes back;
    /// `NoSuchProcess` if `id` is nowhere any more, since it exited.
    ///
    /// The index names `dst` from the moment `id` is in `dst`'s set, and `id`
    /// leaves `prev`'s only after: a cgroup that the index names is not empty,
    /// so it cannot be removed.
    fn commit(
        self,
        id: u64,
        prev: Option<&Arc<Cgroup>>,
        dst: &Arc<Cgroup>,
    ) -> Result<(), NotMoved> {
        let entered = {
            let css_sets = freezer::css_sets();
            let entered = self.enter(id, prev, dst);
            if entered.is_ok() {
                if let Some(prev) = prev {
                    self.leave(id, prev);
                }
                freezer::migrated(&css_sets, id, prev.map(|prev| &**prev), dst);
            }
            entered
        };
        if entered.is_err() {
            detach_chain(dst, id);
            if let Some(prev) = prev {
                charge_unasked(prev, id);
            }
        }
        entered
    }

    fn enter(self, id: u64, prev: Option<&Arc<Cgroup>>, dst: &Arc<Cgroup>) -> Result<(), NotMoved> {
        let mut ids = self.ids(dst).lock();
        if !dst.is_online() {
            return Err(NotMoved::Refused(FsError::NoDevice));
        }
        self.with_index(|index| {
            match (index.get(&id), prev) {
                (Some(now), Some(prev)) if Arc::ptr_eq(now, prev) => {}
                (None, None) => {}
                (None, Some(_)) => return Err(NotMoved::Refused(FsError::NoSuchProcess)),
                (Some(_), _) => return Err(NotMoved::Elsewhere),
            }
            index.insert(id, dst.clone());
            Ok(())
        })?;
        // With the set's lock held (`css_set_lock`), so that its last id is counted
        // out only after its first one was counted in.
        if ids.is_empty() {
            dst.update_populated(true);
        }
        ids.insert(id);
        Ok(())
    }

    /// Take `id` out of `cg`, unless it is back there by now.
    fn leave(self, id: u64, cg: &Arc<Cgroup>) {
        let mut ids = self.ids(cg).lock();
        let back = self.with_index(|index| index.get(&id).is_some_and(|now| Arc::ptr_eq(now, cg)));
        if !back && ids.remove(&id) && ids.is_empty() {
            cg.update_populated(false);
        }
    }
}

/// `attempt` to move a task from the cgroup it is in, again whenever it was
/// moved away from there in the meantime.
fn move_from_where_it_is<T>(
    mut attempt: impl FnMut() -> Result<T, NotMoved>,
) -> Result<T, FsError> {
    loop {
        match attempt() {
            Ok(done) => return Ok(done),
            Err(NotMoved::Refused(error)) => return Err(error),
            Err(NotMoved::Elsewhere) => {}
        }
    }
}

/// Mutate a controller-state map without charging its own arena-map metadata.
/// The memory charge hook walks these maps, so an allocation or final `Arc`
/// drop while one is locked must not recursively enter that walk.
fn mutate_ctrl_state<R>(
    cg: &Cgroup,
    f: impl FnOnce(&mut TcbMap<&'static str, TcbArc<dyn ControllerState>>) -> R,
) -> R {
    let mut states = cg.ctrl_state.lock();
    #[cfg(feature = "cgroup-memory")]
    let _charge_bypass = memory::bypass_charge();
    let done = f(&mut states);
    // What a CPU knows of whose memory cgroup is which is out of date.
    #[cfg(feature = "cgroup-memory")]
    narf_memory::kmem::tasks_moved();
    done
}

/// Clone the small controller-state set under its lock, then release the lock
/// before invoking controller callbacks or allocating caller-owned output.
fn snapshot_ctrl_states(cg: &Cgroup) -> Vec<(&'static str, TcbArc<dyn ControllerState>)> {
    let states = cg.ctrl_state.lock();
    #[cfg(feature = "cgroup-memory")]
    let _charge_bypass = memory::bypass_charge();
    states
        .iter()
        .map(|(&name, state)| (name, state.clone()))
        .collect()
}

/// Clone one controller state under the metadata lock. Controller callbacks
/// may allocate, and allocator charging walks this same map, so every caller
/// must invoke the returned state only after this helper has released the
/// lock.
fn snapshot_ctrl_state(cg: &Cgroup, name: &'static str) -> Option<TcbArc<dyn ControllerState>> {
    cg.ctrl_state.lock().get(name).cloned()
}

/// Member pids of the cgroup whose `memory` state is `state`, and of every
/// cgroup below it: the processes a memory-cgroup OOM may choose from.
/// `None` when no live cgroup carries `state` (it has gone offline).
#[cfg(feature = "cgroup-memory")]
pub(super) fn memcg_member_pids(state: &TcbArc<dyn ControllerState>) -> Option<Vec<u64>> {
    let root = root();
    let carries = |cg: &Arc<Cgroup>| {
        snapshot_ctrl_state(cg, "memory").is_some_and(|s| TcbArc::ptr_eq(&s, state))
    };
    let cg = if carries(&root) {
        root
    } else {
        root.descendants().find(carries)?
    };
    let mut pids = Vec::new();
    subtree_pids(&cg, &mut pids);
    Some(pids)
}

fn root() -> Arc<Cgroup> {
    let root = CGROUP_ROOT.get_or_init(Cgroup::new_root).clone();

    // Linux creates a css for every available controller on the root even
    // before that controller is delegated through cgroup.subtree_control.
    // Besides making root-only/statistical files truthful, this is what lets
    // accounting from a descendant continue all the way to the hierarchy
    // root.  Reconcile here as well as at boot because tests and optional
    // controller registrations may add a controller after the root exists.
    for controller in controller::registered() {
        let name = controller.name();
        let present = { root.ctrl_state.lock().contains_key(name) };
        if !present {
            // Controller construction can allocate and install hooks. Do it
            // without the ctrl_state lock, then use the narrow metadata
            // mutation helper for the insertion itself. A concurrent root()
            // may construct the same state, but entry insertion selects one.
            let state = controller.new_state(None);
            // The live hierarchy's cpuset root is the one whose isolated
            // partitions reach the scheduler.
            #[cfg(feature = "cgroup-cpuset")]
            if let Some(cpuset) = state.as_any().downcast_ref::<cpuset::CpuSetState>() {
                cpuset.mark_hierarchy_root();
            }
            mutate_ctrl_state(&root, |states| {
                states.get_or_insert(name, state);
            });
        }
    }

    root
}

/// The cgroup process `pid` (an outer pid) belongs to, `None` while it is
/// unplaced. Unlike the internal fallback this never constructs the root,
/// so it does not allocate.
pub fn task_cgroup(pid: u64) -> Option<Arc<Cgroup>> {
    TASK_CGROUP.lock().get(&pid).cloned()
}

/// Whether the thread `tid` of process `pid` runs in the cgroup whose id is
/// `cgroup_id` or in one below it: Linux `perf_cgroup_match`, that is
/// `cgroup_is_descendant(task_dfl_cgroup(current), event->cgrp)`. A task
/// with no process (`pid == None`), or one not placed yet, is in the root.
///
/// The perf task-switch hook calls this, so it walks the hierarchy under the
/// membership locks without allocating, cloning or dropping an `Arc`.
pub fn task_in_cgroup_subtree(pid: Option<u64>, tid: u64, cgroup_id: u64) -> bool {
    fn below(cg: &Arc<Cgroup>, cgroup_id: u64) -> bool {
        let mut cur = Some(cg);
        while let Some(c) = cur {
            if c.ino == cgroup_id {
                return true;
            }
            cur = c.parent.as_ref();
        }
        false
    }
    let is_root = || CGROUP_ROOT.get().is_some_and(|root| root.ino == cgroup_id);
    let Some(pid) = pid else {
        return is_root();
    };
    {
        let threads = THREAD_CGROUP.lock();
        if let Some(cg) = threads.get(&tid) {
            return below(cg, cgroup_id);
        }
    }
    let tasks = TASK_CGROUP.lock();
    match tasks.get(&pid) {
        Some(cg) => below(cg, cgroup_id),
        None => is_root(),
    }
}

/// The id of the cgroup that thread `tid` of process `pid` has a place in,
/// `None` before it was given one. Allocation-free, like
/// [`task_in_cgroup_subtree`].
pub fn placed_cgroup_id(pid: u64, tid: u64) -> Option<u64> {
    let own = THREAD_CGROUP.lock().get(&tid).map(|cg| cg.ino);
    own.or_else(|| TASK_CGROUP.lock().get(&pid).map(|cg| cg.ino))
}

/// The id of the cgroup thread `tid` of process `pid` runs in: Linux
/// `cgroup_id(task_dfl_cgroup(current))`, the value `PERF_SAMPLE_CGROUP`
/// renders. A task with no process, or one not placed yet, is in the
/// root; 0 only before the root exists. It takes the membership locks, so
/// perf's overflow interrupt reads the copy that [`PerfHooks::attach`] keeps
/// instead.
pub fn task_cgroup_id(pid: Option<u64>, tid: u64) -> u64 {
    pid.and_then(|pid| placed_cgroup_id(pid, tid))
        .or_else(root_cgroup_id)
        .unwrap_or(0)
}

/// The id of the hierarchy's root, `None` before it exists.
pub fn root_cgroup_id() -> Option<u64> {
    CGROUP_ROOT.get().map(|root| root.ino)
}

/// The cgroup whose id is `id`, `None` once it is removed: Linux
/// `cgroup_get_from_id`.
pub fn cgroup_by_id(id: u64) -> Option<Arc<Cgroup>> {
    let mut pending = Vec::from([CGROUP_ROOT.get()?.clone()]);
    while let Some(cg) = pending.pop() {
        if cg.ino == id {
            return Some(cg);
        }
        pending.append(&mut cg.children_last_first());
    }
    None
}

/// The cgroup at cgroupfs-relative `path` (`""` or `"/"` is the root).
pub fn cgroup_by_path(path: &str) -> Option<Arc<Cgroup>> {
    let mut cur = root();
    for comp in path.split('/').filter(|c| !c.is_empty()) {
        let next = cur.children.lock().get(comp).cloned();
        cur = next?;
    }
    Some(cur)
}

/// Resolve the cgroup a pid currently belongs to (root if unplaced).
fn cgroup_of(pid: u64) -> Arc<Cgroup> {
    // Keep the guard's lifetime explicit: `root()` may reconcile controller
    // state and allocate. Running that fallback while TASK_CGROUP remained
    // locked would let allocator charging recurse through cgroup_of().
    let placed = { TASK_CGROUP.lock().get(&pid).cloned() };
    placed.unwrap_or_else(root)
}

/// Pid of the process performing the current cgroupfs write, for the
/// Linux "write 0 into cgroup.procs = move yourself" form. cgroup membership
/// is keyed by the OUTER ProcessId (every fork/attach path uses it), so this
/// resolves through procfs's OUTER-pid hook — not `current_pid()`, which now
/// returns the caller's namespace-local pid. `None` when the hook is absent
/// (pre-boot, or a build without linux-compat).
fn caller_pid() -> Option<u64> {
    {
        let pid = crate::procfs::current_outer_pid();
        if pid != 0 {
            return Some(pid);
        }
    }
    None
}

/// Invoke `f` with each active `ControllerState` named `name` along the
/// cgroup chain of `pid` (its cgroup up to the root). For controllers
/// whose accounting is driven by an external subsystem — the memory
/// allocator charging pages, the block layer attributing I/O — rather
/// than by membership. The callee downcasts via
/// [`ControllerState::as_any`].
pub fn with_chain_states<F: FnMut(&TcbArc<dyn ControllerState>)>(
    pid: u64,
    name: &'static str,
    mut f: F,
) {
    let mut cur = Some(cgroup_of(pid));
    while let Some(c) = cur {
        let state = c.ctrl_state.lock().get(name).cloned();
        if let Some(s) = state {
            f(&s);
        }
        cur = c.parent.clone();
    }
}

/// Allocation-free variant for final-owner accounting paths. Unlike
/// [`with_chain_states`], an unplaced/exited pid is ignored instead of falling
/// back through `root()`, whose controller reconciliation may allocate. Map
/// lookups, `Arc` clones, parent traversal, and state downcasts do not allocate;
/// callers must keep `f` allocation-free as well.
#[cfg(feature = "cgroup-memory")]
pub(super) fn with_existing_chain_states<F: FnMut(&TcbArc<dyn ControllerState>)>(
    pid: u64,
    name: &'static str,
    mut f: F,
) {
    let mut cur = { TASK_CGROUP.lock().get(&pid).cloned() };
    while let Some(c) = cur {
        let state = c.ctrl_state.lock().get(name).cloned();
        if let Some(s) = state {
            f(&s);
        }
        cur = c.parent.clone();
    }
}

/// `cg` plus every ancestor up to the root, bottom-up — the levels that
/// membership charging walks.
fn charge_chain(cg: &Arc<Cgroup>) -> Vec<Arc<Cgroup>> {
    let mut chain = Vec::new();
    let mut cur = Some(cg.clone());
    while let Some(c) = cur {
        chain.push(c.clone());
        cur = c.parent.clone();
    }
    chain
}

/// Run `on_detach(pid)` for every active controller on every level of
/// `cg`'s chain.
fn detach_chain(cg: &Arc<Cgroup>, pid: u64) {
    for node in charge_chain(cg) {
        for (_, state) in snapshot_ctrl_states(&node) {
            state.on_detach(pid);
        }
    }
}

/// Run `on_attach(id)` for every active controller on every level of `cg`'s
/// chain. A move is not limited, and neither is a way back from one that failed;
/// a fork asks before it creates anything ([`can_fork`]).
fn charge_unasked(cg: &Arc<Cgroup>, id: u64) {
    for node in charge_chain(cg) {
        for (_, state) in snapshot_ctrl_states(&node) {
            state.on_attach(id);
        }
    }
}

/// Linux `cgroup_migrate_vet_dst`: may `dst` receive tasks at all?
fn vet_migration_dst(dst: &Arc<Cgroup>) -> Result<(), FsError> {
    // Only a valid domain, or a threaded cgroup whose thread root is one,
    // can host resources: "domain invalid" refuses every task.
    if !threaded_domain(dst).is_valid_domain() {
        return Err(FsError::Unsupported);
    }
    // A cgroup that is (or could become) a thread root may hold tasks next
    // to threaded controllers, and a threaded cgroup always may: threaded
    // controllers handle internal competition.
    if dst.can_be_thread_root() || dst.is_threaded() {
        return Ok(());
    }
    // No-internal-process constraint (v2 §"No Internal Process
    // Constraint"): a non-root cgroup distributing domain controllers to
    // its children may not hold tasks directly.
    if !dst.enabled.lock().is_empty() {
        return Err(FsError::Busy);
    }
    Ok(())
}

/// Move process `pid` and all its threads into `dst`; if that fails the process
/// stays put. The `cgroup.procs`-write path. `judge` decides whether the process
/// may come out of the cgroup it is in, and it comes out of no other. A write
/// holds [`CGROUP_MUTEX`].
fn place(
    pid: u64,
    dst: &Arc<Cgroup>,
    judge: impl Fn(&Arc<Cgroup>) -> Result<(), FsError>,
) -> Result<(), FsError> {
    // Pid 0 names no process (the idle task, or a caller with no pid); it is
    // never a member.
    if pid == 0 {
        return Err(FsError::InvalidData);
    }
    move_from_where_it_is(|| {
        let src = task_cgroup(pid);
        judge(&src.clone().unwrap_or_else(root))?;
        vet_migration_dst(dst)?;
        // `CGRP_ATTACH_LOCK_PER_THREADGROUP`, or the global one.
        let _attach = Attach::process(pid);
        if is_exiting(pid) {
            return Ok(());
        }
        move_process(pid, src.as_ref(), dst)?;
        migrate_process_threads(pid, dst, rest);
        Ok(())
    })
}

/// Whether the process or thread `id` has exited, so that it left its cgroup for
/// good, though its parent has not reaped it (`PF_EXITING`). A write that names
/// it moves nothing.
fn is_exiting(id: u64) -> bool {
    EXITING_HOOK.get().is_some_and(|hook| hook(id))
}

static EXITING_HOOK: OnceLock<fn(u64) -> bool> = OnceLock::new();

/// Install what answers whether the process or thread with the outer id it is
/// given has left its cgroup by exiting. It is true from before the call of
/// [`task_exited`] or [`thread_exited`] until nothing has the id any more, and
/// false for an id that nothing has. The first one stays.
pub fn install_exiting_hook(hook: fn(u64) -> bool) {
    let _ = EXITING_HOOK.set(hook);
}

/// Move process `pid`'s membership (its leader) from `src` into `dst`; `src` is
/// `None` for one that has no placement yet. Its other threads stay (a
/// `cgroup.threads` write of the leader's tid) until [`migrate_process_threads`]
/// takes them along, as Linux's `cgroup_attach_task(.., threadgroup=true)` moves
/// the whole thread group.
fn move_process(pid: u64, src: Option<&Arc<Cgroup>>, dst: &Arc<Cgroup>) -> Result<(), NotMoved> {
    let prev = task_cgroup(pid);
    match (&prev, src) {
        (None, None) => {}
        (Some(here), Some(src)) if Arc::ptr_eq(here, src) => {}
        // It was in `src` and is nowhere now: it exited.
        (None, Some(_)) => return Err(FsError::NoSuchProcess.into()),
        (Some(_), _) => return Err(NotMoved::Elsewhere),
    }
    if let Some(prev) = &prev {
        if Arc::ptr_eq(prev, dst) {
            return Ok(());
        }
        detach_chain(prev, pid);
    } else {
        // Whoever had the id before is gone.
        release(pid);
    }
    charge_unasked(dst, pid);
    Placed::Process.commit(pid, prev.as_ref(), dst)?;
    perf_cgroup_attach(pid);
    #[cfg(feature = "cgroup-psi")]
    psi::publish(pid, Some(dst));
    freeze_on_move(pid, prev.as_ref(), dst);
    if let Some(prev) = &prev {
        prev.notify_events();
    }
    dst.notify_events();
    Ok(())
}

/// Move `pid` into the cgroup that `dst` finds, unconditionally —
/// fork inheritance and boot placement, where the process already exists.
/// `dst` finds the cgroup of a task, or the root. If that one is removed before
/// `pid` is in it, the task has left it, and `dst` is asked again.
fn place_forced(pid: u64, dst: impl Fn() -> Arc<Cgroup>) {
    let _change = Change::begin_for(pid, pid);
    while pid != 0 && !try_place_forced(pid, &dst(), None) {}
}

/// Whether that is all: `pid` is in `dst` now, or it has exited. A new process
/// comes with its `fork`.
fn try_place_forced(pid: u64, dst: &Arc<Cgroup>, fork: Option<&mut Fork>) -> bool {
    let prev = TASK_CGROUP.lock().get(&pid).cloned();
    if let Some(prev) = &prev {
        if Arc::ptr_eq(prev, dst) {
            return true;
        }
        detach_chain(prev, pid);
    } else {
        // Whoever had the id before is gone.
        release(pid);
    }
    match fork {
        Some(fork) => fork.charge(dst, pid),
        None => charge_unasked(dst, pid),
    }
    match Placed::Process.commit(pid, prev.as_ref(), dst) {
        Ok(()) => {}
        Err(NotMoved::Refused(FsError::NoSuchProcess)) => return true,
        Err(_) => return false,
    }
    perf_cgroup_attach(pid);
    #[cfg(feature = "cgroup-psi")]
    psi::publish(pid, Some(dst));
    freeze_on_move(pid, prev.as_ref(), dst);
    if let Some(prev) = &prev {
        // Threads are there only if the process was.
        migrate_process_threads(pid, dst, || {});
        prev.notify_events();
    }
    dst.notify_events();
    true
}

// ── perf_event's view of the hierarchy ──────────────────────────────

/// What Linux's `perf_event_cgrp_subsys` does when the hierarchy changes. The
/// perf code sits above this crate and installs it. Both hooks run in task
/// context. `css_online` runs with no cgroup lock held, `attach` with
/// `cgroup_threadgroup_rwsem`: it does not sleep, nor put a task in a cgroup or
/// take one out.
#[derive(Clone, Copy, Debug)]
pub struct PerfHooks {
    /// `perf_cgroup_css_online`: this cgroup was made.
    pub css_online: fn(&Arc<Cgroup>),
    /// `perf_cgroup_attach`: the thread `tid` (a process's first thread by its
    /// pid) is in another cgroup from now on, or in its first one.
    pub attach: fn(tid: u64),
}

static PERF_HOOKS: OnceLock<PerfHooks> = OnceLock::new();

/// Install perf's hooks. The first ones stay.
pub fn install_perf_hooks(hooks: PerfHooks) {
    let _ = PERF_HOOKS.set(hooks);
}

fn perf_cgroup_attach(tid: u64) {
    if let Some(hooks) = PERF_HOOKS.get() {
        (hooks.attach)(tid);
    }
}

// ── Lifecycle hooks called by the userspace crate ───────────────────

/// Place a process that the kernel makes itself (e.g. init) into the root cgroup.
pub fn attach_to_root(pid: u64) {
    place_forced(pid, root);
}

/// Linux `cgroup_can_fork`: may the task `parent_tid` (of process
/// `parent_pid`) fork a child into its cgroup? Asked of every active
/// controller on every level up to the root before fork or clone creates
/// anything; `None` is the fork's -EAGAIN (`pids.max`).
///
/// Like all that a fork or an exec asks here, it may have to wait for a move of the
/// process, asleep: the caller holds no spinlock.
pub fn can_fork(parent_pid: u64, parent_tid: u64) -> Option<Fork> {
    let _change = Change::begin(parent_pid);
    Fork::begin(&thread_cgroup_of(parent_tid, parent_pid))
}

/// A fork under way, as far as cgroups go (the `cset`, `cgrp` and `kill_seq` of
/// Linux's `kernel_clone_args`): the child is counted where it is to start.
/// Dropping it takes back what the child did not use (`cgroup_cancel_fork`).
#[derive(Debug)]
#[must_use = "the child is not counted once this is dropped"]
pub struct Fork {
    /// Where the child starts.
    cgroup: Arc<Cgroup>,
    /// [`Cgroup::kill_seq`] of it before the child was made.
    kill_seq: u64,
    /// The cgroup it was to start in before that one was killed.
    killed: bool,
    /// The states that have counted the child and that it has not joined.
    counted: Vec<TcbArc<dyn ControllerState>>,
}

impl Fork {
    fn begin(cgroup: &Arc<Cgroup>) -> Option<Self> {
        let mut fork = Fork {
            cgroup: cgroup.clone(),
            kill_seq: cgroup.kill_seq.load(Ordering::Acquire),
            killed: false,
            counted: Vec::new(),
        };
        let chain = charge_chain(cgroup);
        for (level, node) in chain.iter().enumerate() {
            for (name, state) in snapshot_ctrl_states(node) {
                match state.can_fork() {
                    ForkCharge::Uncounted => {}
                    ForkCharge::Counted => fork.counted.push(state),
                    ForkCharge::Refused => {
                        tell_of_refusal(&chain, level, name);
                        return None;
                    }
                }
            }
        }
        Some(fork)
    }

    /// The child `id` joins every level of `dst`'s chain. Those that have counted
    /// it do not count it again.
    fn charge(&mut self, dst: &Arc<Cgroup>, id: u64) {
        if !Arc::ptr_eq(&self.cgroup, dst) {
            // Whoever forks was moved: a write that came before that has killed
            // them, one that comes later finds the child or is seen here.
            self.killed = self.is_killed();
            self.kill_seq = dst.kill_seq.load(Ordering::Acquire);
            self.cgroup = dst.clone();
        }
        for node in charge_chain(dst) {
            for (_, state) in snapshot_ctrl_states(&node) {
                let counted = self.counted.iter().position(|c| TcbArc::ptr_eq(c, &state));
                match counted {
                    Some(at) => {
                        self.counted.swap_remove(at);
                        state.on_fork(id);
                    }
                    None => state.on_attach(id),
                }
            }
        }
    }

    /// The new process `child` starts in the cgroup of the thread that forks.
    /// Linux copies the *forking thread's* css_set, so a process forked by a
    /// thread that was moved into a threaded cgroup starts there, not in its
    /// parent process's.
    pub fn join_process(&mut self, parent_tid: u64, parent_tgid: u64, child: u64) {
        let _change = Change::begin_for(parent_tgid, child);
        while child != 0
            && !try_place_forced(
                child,
                &thread_cgroup_of(parent_tid, parent_tgid),
                Some(&mut *self),
            )
        {}
    }

    /// The new thread `child` starts in the cgroup of the one that creates it,
    /// which may be a threaded-subtree override.
    pub fn join_thread(&mut self, parent_tid: u64, parent_tgid: u64, child: u64) {
        let _change = Change::begin_for(parent_tgid, child);
        inherit_thread(parent_tid, parent_tgid, child, Some(self));
    }

    /// `cgroup.kill` was written since the fork began, so that the child, which
    /// was not there yet, has to go as well (`cgroup_post_fork`). Asked once the
    /// child is in its cgroup.
    pub fn is_killed(&self) -> bool {
        self.killed || self.cgroup.kill_seq.load(Ordering::Acquire) != self.kill_seq
    }
}

impl Drop for Fork {
    fn drop(&mut self) {
        for state in &self.counted {
            state.cancel_fork();
        }
    }
}

/// Linux `pids_event`: a fork into the first cgroup of `chain` was refused by the
/// controller `name` at `level`. The levels from there up count that, and their event
/// files change.
fn tell_of_refusal(chain: &[Arc<Cgroup>], level: usize, name: &'static str) {
    use core::fmt::Write as _;
    let state_of = |cg: &Arc<Cgroup>| Some((cg.clone(), snapshot_ctrl_state(cg, name)?));
    if let Some((cg, state)) = chain.iter().find_map(state_of) {
        if state.fork_failed() {
            let _ = writeln!(
                narf_console::Writer,
                "cgroup: fork rejected by {name} controller in {}",
                cgroup_path(&cg)
            );
        }
    }
    for (above, (cg, state)) in chain.iter().skip(level).filter_map(state_of).enumerate() {
        for &file in state.fork_refused(above == 0) {
            if !cg.is_root() {
                cg.notify_file(file);
            }
        }
    }
}

/// Fork/clone inheritance: a child process joins its parent's cgroup.
pub fn fork_inherit(parent_pid: u64, child_pid: u64) {
    place_forced(child_pid, || cgroup_of(parent_pid));
}

/// Linux `cgroup_post_fork`: the thread `tid` is in its cgroup, its ids are
/// published and it has not run yet. Its placement came before that, when neither
/// the scheduler nor the freezer could reach the task, so what they do to the
/// tasks of the cgroup reaches it now. Nothing that holds [`Attach`] comes in
/// between, and what came after the placement has found the task there. A write to
/// `cgroup.freeze` can come in between: either it finds the thread, whose ids are
/// published, or its answer is found here.
pub fn post_fork(tid: u64) {
    let _change = Change::begin(process_of_thread(tid).unwrap_or(tid));
    let Some(cgroup) = placement(tid) else {
        return;
    };
    settle(tid, &cgroup);
    if cgroup.freezer.is_freezing() {
        // It counts as frozen once it has gone to sleep (`cgroup_post_fork`).
        freezer::tell(tid);
    }
}

/// The thread `tid`, which is in `cgroup`, has the `cpu` and `cpuset` settings of
/// the moment: a write to those files waits for no [`Change`]. A cgroup without the
/// controller leaves its tasks to the nearest one above it that has it.
fn settle(tid: u64, cgroup: &Arc<Cgroup>) {
    let chain = charge_chain(cgroup);
    for name in ["cpu", "cpuset"] {
        let nearest = chain.iter().find_map(|cg| snapshot_ctrl_state(cg, name));
        if let Some(state) = nearest {
            state.post_fork(tid);
        }
    }
}

/// Linux `cgrp->dom_cgrp`: the nearest cgroup at or above `cg` that is not
/// threaded. That is the thread root for a threaded cgroup and the cgroup
/// itself for any domain, "domain invalid" included.
fn threaded_domain(cg: &Arc<Cgroup>) -> Arc<Cgroup> {
    let mut current = cg.clone();
    while current.is_threaded() {
        let Some(parent) = current.parent.clone() else {
            break;
        };
        current = parent;
    }
    current
}

/// The cgroup thread `tid` of process `tgid` sits in: its own placement
/// for a non-leader thread, the process's for the leader (whose tid is the
/// tgid).
fn thread_cgroup_of(tid: u64, tgid: u64) -> Arc<Cgroup> {
    THREAD_CGROUP
        .lock()
        .get(&tid)
        .cloned()
        .unwrap_or_else(|| cgroup_of(tgid))
}

/// The ids in `set`. As many as a program makes tasks.
fn ids_in(set: &IrqSafeSpinLock<TcbSet<u64>>) -> Vec<u64> {
    narf_lib::sync::snapshot_pre_reserved(
        || set.lock(),
        |ids| ids.len(),
        |ids, out| out.extend(ids.iter().copied()),
    )
}

/// A whole-process move (`cgroup.procs`, boot placement) takes every non-leader
/// thread recorded in [`THREADS`] along, so none stays behind in the previous
/// cgroup's `cgroup.threads`. It ends when the process is moved on from `dst`: that
/// move takes the threads, and they are not taken back. One that exits stays where it
/// is (`cgroup_migrate_add_task`). `pause` is called after every [`STEP`] of them.
fn migrate_process_threads(pid: u64, dst: &Arc<Cgroup>, pause: fn()) {
    let (mut last, mut seen) = (0, 0_usize);
    while let Some(tid) = next_thread(pid, last) {
        last = tid;
        seen += 1;
        if seen % STEP == 0 {
            pause();
        }
        let from = { THREAD_CGROUP.lock().get(&tid).cloned() };
        let Some(from) = from.filter(|_| !is_exiting(tid)) else {
            continue;
        };
        if !Arc::ptr_eq(&cgroup_of(pid), dst) {
            return;
        }
        let _ = place_thread(tid, pid, Some(&from), dst, None);
    }
}

/// Move one thread into `dst`, from its own placement `src` if one is given and
/// else from wherever it is.
fn place_thread(
    tid: u64,
    tgid: u64,
    src: Option<&Arc<Cgroup>>,
    dst: &Arc<Cgroup>,
    fork: Option<&mut Fork>,
) -> Result<(), NotMoved> {
    if tid == 0 {
        return Err(FsError::InvalidData.into());
    }
    let previous = THREAD_CGROUP.lock().get(&tid).cloned();
    if let Some(src) = src {
        match &previous {
            Some(here) if Arc::ptr_eq(here, src) => {}
            Some(_) => return Err(NotMoved::Elsewhere),
            // It lost its placement when it exited.
            None => return Err(FsError::NoSuchProcess.into()),
        }
    }
    if previous.as_ref().is_some_and(|old| Arc::ptr_eq(old, dst)) {
        if tgid != 0 && process_of_thread(tid).is_none() {
            record_thread(tid, tgid);
        }
        return Ok(());
    }
    match &previous {
        Some(old) => detach_chain(old, tid),
        // Whoever had the id before is gone.
        None => release(tid),
    }
    match fork {
        Some(fork) => fork.charge(dst, tid),
        None => charge_unasked(dst, tid),
    }
    Placed::Thread.commit(tid, previous.as_ref(), dst)?;
    perf_cgroup_attach(tid);
    if let Some(old) = &previous {
        old.notify_events();
    }
    if tgid != 0 {
        record_thread(tid, tgid);
    }
    // A thread with no placement of its own was where its process is.
    let src = previous.or_else(|| (tgid != 0).then(|| cgroup_of(tgid)));
    freeze_on_move(tid, src.as_ref(), dst);
    dst.notify_events();
    Ok(())
}

/// Ordinary CLONE_THREAD inheritance: the new Linux TID starts in the
/// creating thread's css_set, which may be a threaded-subtree override.
pub fn fork_thread_inherit(parent_tid: u64, parent_tgid: u64, child_tid: u64) {
    let _change = Change::begin_for(parent_tgid, child_tid);
    inherit_thread(parent_tid, parent_tgid, child_tid, None);
}

fn inherit_thread(parent_tid: u64, parent_tgid: u64, child_tid: u64, mut fork: Option<&mut Fork>) {
    loop {
        let dst = thread_cgroup_of(parent_tid, parent_tgid);
        let placed = place_thread(child_tid, parent_tgid, None, &dst, fork.as_deref_mut());
        // A cgroup that was removed is one the creating thread has left.
        if placed.is_ok() || dst.is_online() {
            return;
        }
    }
}

/// `clone3(CLONE_INTO_CGROUP)`: put the new process `child` into `dst`, or
/// with `thread` the new thread `child` of the process `parent_tgid`. The
/// calling thread `parent_tid` needs what opening and writing `cgroup.procs`
/// of `dst` would take: write permission on it and on that of the common
/// ancestor of its own cgroup and `dst`, and with `nsdelegate` both in its
/// cgroup namespace. A controller of `dst` that takes no more tasks refuses it
/// with `TryAgain`.
///
/// Linux ref: `kernel/cgroup/cgroup.c::cgroup_css_set_fork`,
/// `cgroup_can_fork`.
pub fn clone_into(
    dst: &Arc<Cgroup>,
    parent_tid: u64,
    parent_tgid: u64,
    child: u64,
    thread: bool,
) -> Result<Fork, FsError> {
    // Held as on Linux until the child has its place, so that what `dst` was asked
    // about is so still then.
    let _one_at_a_time = match CGROUP_MUTEX.try_lock() {
        Some(held) => held,
        None => crate::wait_sync(CGROUP_MUTEX.lock()),
    };
    if !dst.is_online() {
        return Err(FsError::NoDevice);
    }
    let caller = Mover::current();
    caller.may_write(dst)?;
    let (_change, src) = loop {
        // Where the child would start.
        let src = thread_cgroup_of(parent_tid, parent_tgid);
        caller.may_migrate(&src, dst)?;
        let change = Change::begin_for(parent_tgid, child);
        // The caller may have been moved since, and what it may do depends on
        // where it is.
        if Arc::ptr_eq(&src, &thread_cgroup_of(parent_tid, parent_tgid)) {
            break (change, src);
        }
    };
    vet_migration_dst(dst)?;
    if thread {
        vet_thread_move(&src, dst)?;
    }
    let mut fork = Fork::begin(dst).ok_or(FsError::TryAgain)?;
    if thread {
        attach_thread(&src, dst, parent_tgid, child, Some(&mut fork))?;
    } else if child == 0 {
        return Err(FsError::InvalidData);
    } else if !try_place_forced(child, dst, Some(&mut fork)) {
        return Err(FsError::NoDevice);
    }
    Ok(fork)
}

/// One thread, unlike a process, moves only within its threaded domain.
fn vet_thread_move(src: &Arc<Cgroup>, dst: &Arc<Cgroup>) -> Result<(), FsError> {
    if Arc::ptr_eq(&threaded_domain(src), &threaded_domain(dst)) {
        Ok(())
    } else {
        Err(FsError::Unsupported)
    }
}

/// `clone3(CLONE_INTO_CGROUP|CLONE_THREAD)` placement by a thread in `src`.
/// Linux permits a single-thread move only within one threaded domain; crossing
/// domain roots is `EOPNOTSUPP`
/// (`cgroup_attach_permissions(..., threadgroup=false)`).
fn attach_thread(
    src: &Arc<Cgroup>,
    dst: &Arc<Cgroup>,
    parent_tgid: u64,
    child_tid: u64,
    mut fork: Option<&mut Fork>,
) -> Result<(), FsError> {
    vet_migration_dst(dst)?;
    vet_thread_move(src, dst)?;
    move_from_where_it_is(|| place_thread(child_tid, parent_tgid, None, dst, fork.as_deref_mut()))
}

/// The kernel's own [`clone_into`] of a thread, by the cgroupfs-relative
/// `path`: nobody's permission is asked.
pub fn attach_thread_by_path(
    path: &str,
    parent_tid: u64,
    parent_tgid: u64,
    child_tid: u64,
) -> Result<(), FsError> {
    let dst = cgroup_by_path(path).ok_or(FsError::NotFound)?;
    let _change = Change::begin_for(parent_tgid, child_tid);
    let src = thread_cgroup_of(parent_tid, parent_tgid);
    attach_thread(&src, &dst, parent_tgid, child_tid, None)
}

/// The kernel's own move of the process `pid` into the cgroup at `path`
/// (cgroupfs-relative, e.g. `/system.slice/foo.service`; `""` or `"/"` = the
/// root cgroup): nobody's permission is asked. For a time when nobody else
/// changes the hierarchy.
pub fn attach_by_path(path: &str, pid: u64) -> Result<(), FsError> {
    let cur = cgroup_by_path(path).ok_or(FsError::NotFound)?;
    place(pid, &cur, |_| Ok(()))
}

/// The thread `tid` of process `pid` runs a new program as the process, whose
/// other threads are gone: Linux `de_thread` makes it the leader, and it stays in
/// the cgroup it is in, which in a threaded subtree need not be the one of the
/// leader before. Here the leader's id goes there, and `tid` counts no more.
pub fn thread_becomes_leader(tid: u64, pid: u64) {
    let _change = Change::begin(pid);
    let own = { THREAD_CGROUP.lock().remove(&tid) };
    let Some(cgroup) = own else {
        freezer::leader_gone(pid, false);
        return;
    };
    // As in an exit, it has no place any more when the levels hear of it. One of
    // the two is counted at any time, and the cgroup is not empty.
    detach_chain(&cgroup, tid);
    let src = task_cgroup(pid);
    let moved = move_process(pid, src.as_ref(), &cgroup);
    debug_assert!(moved.is_ok(), "nothing else moves the process now");
    settle(pid, &cgroup);
    forget_process_of(tid);
    cgroup.forget(&cgroup.threads, tid);
    freezer::leader_gone(pid, false);
    cgroup.notify_events();
}

/// The main thread of the process `pid` exited while others go on. The process stays
/// where it is, but nothing waits for that thread to freeze.
pub fn leader_exited(pid: u64) {
    freezer::leader_gone(pid, true);
}

/// The process whose main thread exited lives on in the thread that has its id now:
/// that one hears whether the cgroup is to be frozen.
pub fn leader_replaced(pid: u64) {
    if placement(pid).is_some_and(|cg| cg.freezer.is_freezing()) {
        freezer::tell(pid);
    }
}

/// A non-leader thread exited: drop its threaded-subtree override and
/// controller charges. Process membership remains owned by `task_exited`. It does
/// not wait: if the process is being moved, whoever moves it does this.
pub fn thread_exited(tid: u64) {
    let process = process_of_thread(tid).unwrap_or(tid);
    if let Some(_change) = Change::begin_exit(process, tid, Left::Thread) {
        forget_thread(tid);
    }
}

/// [`thread_exited`], while nothing moves the process. Nobody waits for such a
/// thread, so it is released at once.
fn forget_thread(tid: u64) {
    forget_process_of(tid);
    let previous = THREAD_CGROUP.lock().remove(&tid);
    if let Some(cgroup) = previous {
        detach_chain(&cgroup, tid);
        cgroup.forget(&cgroup.threads, tid);
        cgroup.notify_events();
    }
}

/// A process exited: drop its membership and uncharge controllers, but for what counts
/// it until it is reaped ([`task_released`]). It does not wait: if the process is being
/// moved, whoever moves it does this.
pub fn task_exited(pid: u64) {
    let how = Left::Process { reaped: false };
    if let Some(_change) = Change::begin_exit(pid, pid, how) {
        forget_process(pid);
    }
}

/// [`task_exited`], while nothing moves the process.
fn forget_process(pid: u64) {
    let cg = mutate_task_cgroup(|membership| membership.remove(&pid));
    #[cfg(feature = "cgroup-psi")]
    psi::publish(pid, None);
    if let Some(cg) = cg {
        exit_chain(&cg, pid);
        cg.forget(&cg.members, pid);
        cg.notify_events();
    }
    // Sweep any thread entry for `pid` itself or sibling `CLONE_THREAD` TIDs
    // belonging to `pid` that outlived leader teardown or raced thread cleanup,
    // so `cgroup.threads` cannot stay non-empty and wedge `populated 1`.
    forget_thread(pid);
    while let Some(tid) = next_thread(pid, 0) {
        forget_thread(tid);
    }
    let namespace = TASK_NS_ROOT.lock().remove(&pid);
    // With the lock free: it may be the last one that keeps its cgroup.
    drop(namespace);
}

/// What a process that has exited keeps until it is reaped (Linux keeps its `css_set`
/// until `cgroup_task_free`), by its id. Nothing is kept for one of the root cgroup.
static ZOMBIES: IrqSafeSpinLock<TcbMap<u64, Zombie>> = IrqSafeSpinLock::new(TcbMap::new());

struct Zombie {
    /// Where it was, which `/proc/<pid>/cgroup` shows on.
    cgroup: Arc<Cgroup>,
    /// The states that count it still ([`ControllerState::counts_zombies`]).
    counting: TcbVec<TcbArc<dyn ControllerState>>,
    /// The cgroup is not gone before that, nor is what the controllers had for the process,
    /// whatever is removed or turned off (`css_set::dfl_cgrp`, `css_set::subsys`).
    _refs: (Option<Arc<Refs>>, TcbVec<Arc<Css>>),
}

/// Linux `cgroup_task_release`, from `release_task`: the process that had the id `id` was
/// reaped, or nobody waits for it, and nothing has the id any more. Does nothing for the
/// id of something else. It does not wait.
pub fn task_released(id: u64) {
    if !threadgroup::reaped_early(id) {
        release(id);
    }
}

/// [`task_released`], once the task has left its cgroup.
fn release(id: u64) {
    // Dropped with the lock free.
    let zombie = { ZOMBIES.lock().remove(&id) };
    if let Some(zombie) = zombie {
        for state in zombie.counting.iter() {
            state.on_release(id);
        }
    }
}

/// [`detach_chain`] for the process `pid`, which exited, but for what it keeps until it is
/// reaped ([`ZOMBIES`]).
fn exit_chain(cg: &Arc<Cgroup>, pid: u64) {
    let mut counting = TcbVec::new();
    // Of each controller the nearest one, which keeps those above it.
    let mut nearest: TcbVec<Arc<Css>> = cg.perf_event.get().into_iter().collect();
    for node in charge_chain(cg) {
        for (_, state) in snapshot_ctrl_states(&node) {
            if let Some(css) = css_of(&state) {
                if nearest.iter().all(|near| near.subsys() != css.subsys()) {
                    nearest.push(css);
                }
            }
            // What the root counts shows nowhere (`pids_uncharge` leaves it out).
            if state.counts_zombies() && !node.is_root() {
                counting.push(state);
            } else {
                state.on_detach(pid);
            }
        }
    }
    if !cg.is_root() {
        let zombie = Zombie {
            cgroup: cg.clone(),
            counting,
            _refs: (cg.pin(), nearest),
        };
        let before = { ZOMBIES.lock().insert(pid, zombie) };
        drop(before);
    }
}

/// Test-only seam for the lock/allocator recursion that can occur when a
/// membership-map mutation needs a fresh BTreeMap node. The real allocator
/// reaches the same charge hook from inside `insert`/`remove`; invoking it
/// directly makes the regression deterministic instead of depending on slab
/// state. Without `mutate_task_cgroup`'s bypass this call self-deadlocks.
#[cfg(feature = "cgroup-memory")]
#[doc(hidden)]
pub fn membership_charge_reentry_for_test(pid: u64, delta_bytes: i64) -> bool {
    mutate_task_cgroup(|_| memory::charge_hook_for_test(pid, delta_bytes))
}

/// Deterministically exercise allocator charging while the current cgroup's
/// controller-state map is being mutated. Without the metadata bypass this
/// re-enters `with_chain_states` and self-deadlocks on `ctrl_state`.
#[cfg(feature = "cgroup-memory")]
#[doc(hidden)]
pub fn ctrl_state_charge_reentry_for_test(pid: u64, delta_bytes: i64) -> bool {
    let cg = cgroup_of(pid);
    mutate_ctrl_state(&cg, |_| memory::charge_hook_for_test(pid, delta_bytes))
}

/// Exercise a controller read callback that re-enters memory charging. This
/// is the deterministic form of a formatted cgroup attribute read refilling
/// the allocator while `ctrl_state` is held.
#[cfg(feature = "cgroup-memory")]
#[doc(hidden)]
pub fn ctrl_read_charge_reentry_for_test(pid: u64, delta_bytes: i64) -> bool {
    use core::any::Any;

    #[derive(Debug)]
    struct ChargeOnRead {
        pid: u64,
        delta_bytes: i64,
        allowed: Arc<AtomicBool>,
    }

    impl ControllerState for ChargeOnRead {
        fn files(&self) -> &'static [&'static str] {
            &["__test.charge_on_read"]
        }

        fn read(&self, _file: &str) -> String {
            self.allowed.store(
                memory::charge_hook_for_test(self.pid, self.delta_bytes),
                Ordering::Release,
            );
            String::new()
        }

        fn as_any(&self) -> &dyn Any {
            self
        }
    }

    let cg = cgroup_of(pid);
    let allowed = Arc::new(AtomicBool::new(false));
    mutate_ctrl_state(&cg, |states| {
        states.insert(
            "__test_charge_on_read",
            TcbArc::new(ChargeOnRead {
                pid,
                delta_bytes,
                allowed: allowed.clone(),
            }),
        );
    });
    let file = CgroupAttrFile {
        cg: cg.clone(),
        kind: FileKind::Ctrl("__test_charge_on_read", "__test.charge_on_read"),
        ino: 0,
        seen_gen: AtomicU64::new(0),
        opener: None,
    };
    let _ = file.content();
    mutate_ctrl_state(&cg, |states| {
        states.remove("__test_charge_on_read");
    });
    allowed.load(Ordering::Acquire)
}

/// Inject memory charging after `memory.high`/`memory.max` has been copied
/// out of its field lock but before the line is formatted.
#[cfg(feature = "cgroup-memory")]
#[doc(hidden)]
pub fn memory_limit_read_charge_reentry_for_test(pid: u64, file: &str, delta_bytes: i64) -> bool {
    let cg = cgroup_of(pid);
    snapshot_ctrl_state(&cg, "memory")
        .map(|state| {
            state
                .as_any()
                .downcast_ref::<memory::MemoryState>()
                .map(|state| state.limit_read_charge_reentry_for_test(file, pid, delta_bytes))
                .unwrap_or(false)
        })
        .unwrap_or(false)
}

// ── cgroup namespace (CLONE_NEWCGROUP) ──────────────────────────────

impl crate::NsObject for CgroupNamespace {
    fn as_any(&self) -> &dyn core::any::Any {
        self
    }
    fn into_any_arc(
        self: alloc::sync::Arc<Self>,
    ) -> alloc::sync::Arc<dyn core::any::Any + Send + Sync> {
        self
    }
    fn ns_id(&self) -> u64 {
        self.id
    }
    fn ns_type(&self) -> u32 {
        crate::NS_TYPE_CGROUP
    }
}

impl Drop for CgroupNamespace {
    fn drop(&mut self) {
        // Retire the tree entry: an entry outliving its namespace would
        // answer a lookup with an id nothing can be reached through.
        crate::ns_tree_remove(self.id);
    }
}

/// A cgroup namespace has its own nsfs identity even when two namespaces
/// happen to use the same cgroup directory as their visible root.
#[derive(Debug)]
pub struct CgroupNamespace {
    id: u64,
    root: Arc<Cgroup>,
    /// `cgroup_ns->root_cset`: the root is not gone while the namespace is there.
    _refs: Option<Arc<Refs>>,
    /// `cgroup_ns->user_ns`: the user namespace of the task that created this
    /// one, per `copy_cgroup_ns`'s `new_ns->user_ns = get_user_ns(user_ns)`.
    /// `setns` into it is gated on CAP_SYS_ADMIN here as well as in the
    /// caller's own namespace. `None` is the initial user namespace.
    owner: Option<Arc<dyn crate::NsOwner>>,
    /// `alloc_cgroup_ns` allocates with GFP_KERNEL_ACCOUNT.
    _memory: narf_memory::KernelCharge,
}

impl CgroupNamespace {
    fn new(root: Arc<Cgroup>) -> Arc<Self> {
        Self::new_owned_by(root, None)
    }

    fn new_owned_by(root: Arc<Cgroup>, owner: Option<Arc<dyn crate::NsOwner>>) -> Arc<Self> {
        let id = crate::alloc_mount_ns_id();
        let owner_id = owner.as_ref().map_or(0, |o| o.ns_id());
        // After the `Arc`: the tree holds a weak handle, so there is nothing
        // to downgrade until the object exists.
        let ns = Arc::new(Self {
            id,
            _refs: root.pin(),
            root,
            owner,
            _memory: narf_memory::KernelCharge::current_anyway(core::mem::size_of::<Self>() as u64),
        });
        crate::ns_tree_add(
            id,
            crate::NS_TYPE_CGROUP,
            owner_id,
            Arc::downgrade(&ns) as alloc::sync::Weak<dyn crate::NsObject>,
        );
        ns
    }

    pub fn id(&self) -> u64 {
        self.id
    }

    /// The user namespace this one belongs to. The caller downcasts through
    /// [`crate::NsOwner::as_any`]; `None` is the initial user namespace.
    pub fn owner(&self) -> Option<&Arc<dyn crate::NsOwner>> {
        self.owner.as_ref()
    }
}

static INITIAL_CGROUP_NS: OnceLock<Arc<CgroupNamespace>> = OnceLock::new();

fn initial_cgroup_namespace() -> Arc<CgroupNamespace> {
    INITIAL_CGROUP_NS
        .get_or_init(|| CgroupNamespace::new(root()))
        .clone()
}

/// pid → its cgroup namespace. A process appears here once it unshares or
/// joins a namespace; absent means the shared initial namespace.
static TASK_NS_ROOT: IrqSafeSpinLock<TcbMap<u64, Arc<CgroupNamespace>>> =
    IrqSafeSpinLock::new(TcbMap::new());

/// `CLONE_NEWCGROUP`: make `pid`'s *current* cgroup its
/// cgroup-namespace root, so subsequent `/proc/[pid]/cgroup` paths
/// render relative to it (the v2 cgroup-namespace contract).
pub fn unshare_cgroup_ns(pid: u64) {
    unshare_cgroup_ns_owned_by(pid, None)
}

/// [`unshare_cgroup_ns`] recording the creating task's user namespace, which
/// is what a later `setns` into this namespace is measured against.
pub fn unshare_cgroup_ns_owned_by(pid: u64, owner: Option<Arc<dyn crate::NsOwner>>) {
    let cur = cgroup_of(pid);
    set_ns_root(pid, CgroupNamespace::new_owned_by(cur, owner));
}

/// Namespace object named by `/proc/<pid>/ns/cgroup`.
pub fn cgroup_namespace_of(pid: u64) -> Arc<CgroupNamespace> {
    TASK_NS_ROOT
        .lock()
        .get(&pid)
        .cloned()
        .unwrap_or_else(initial_cgroup_namespace)
}

/// Join an existing cgroup namespace through `setns(2)`.
pub fn install_cgroup_namespace(pid: u64, ns: Arc<CgroupNamespace>) {
    narf_memory::debug_assert_shared(&*ns);
    set_ns_root(pid, ns);
}

fn set_ns_root(pid: u64, ns: Arc<CgroupNamespace>) {
    let old = TASK_NS_ROOT.lock().insert(pid, ns);
    // With the lock free, as when a process exits.
    drop(old);
}

/// Inherit the cgroup-namespace root from parent to child at fork.
pub fn fork_inherit_ns(parent_pid: u64, child_pid: u64) {
    let r = TASK_NS_ROOT.lock().get(&parent_pid).cloned();
    if let Some(r) = r {
        set_ns_root(child_pid, r);
    }
}

/// Path of `cg` relative to a cgroup-namespace root (`/` when `cg` is
/// the root). Linux preserves sibling visibility using `..` components rather
/// than leaking an absolute host-hierarchy path.
fn cgroup_path_relative(cg: &Arc<Cgroup>, nsroot: &Arc<Cgroup>) -> String {
    let target = cgroup_components(cg);
    let namespace = cgroup_components(nsroot);
    let common = target
        .iter()
        .zip(namespace.iter())
        .take_while(|(target, namespace)| target == namespace)
        .count();

    let mut relative = String::new();
    for _ in common..namespace.len() {
        relative.push_str("/..");
    }
    for component in &target[common..] {
        relative.push('/');
        relative.push_str(component);
    }
    if relative.is_empty() {
        relative.push('/');
    }
    relative
}

/// `/proc/[pid]/cgroup` content: the v2 single-line form `0::<path>\n`.
/// `/proc/<pid>/cgroup` for target process `pid`, rendered relative to the
/// cgroup namespace of the READER (`reader_pid`, an outer ProcessId) — NOT the
/// target's. This is the Linux contract: `/proc/<pid>/cgroup` shows the path
/// namespaced to the process that opened the file. A reader outside any cgroup
/// namespace (e.g. PID 1) therefore sees the ABSOLUTE path even for a target
/// that is itself in a cgroup namespace — which is exactly what lets PID 1
/// attribute a service's `sd_notify(READY=1)` to its unit via
/// `manager_get_unit_by_pidref_cgroup` (it reads `/proc/<service>/cgroup` and
/// matches `/system.slice/<unit>`). Keying the relativization on the TARGET's
/// namespace made a namespaced service (ProtectControlGroups= → CLONE_NEWCGROUP)
/// read back as `0::/` to PID 1, so the match failed and every such
/// `Type=notify` service timed out.
///
/// A process that has exited keeps the path of the cgroup it was in until it is reaped,
/// with ` (deleted)` once that one was removed (`proc_cgroup_show`).
pub fn proc_pid_cgroup(pid: u64, reader_pid: u64) -> Vec<u8> {
    // One lock at a time.
    let zombie = || ZOMBIES.lock().get(&pid).map(|zombie| zombie.cgroup.clone());
    let cg = task_cgroup(pid).or_else(zombie).unwrap_or_else(root);
    let namespace = TASK_NS_ROOT.lock().get(&reader_pid).cloned();
    let path = match namespace {
        Some(namespace) => cgroup_path_relative(&cg, &namespace.root),
        None => cgroup_path(&cg),
    };
    let deleted = if cg.is_online() { "" } else { " (deleted)" };
    format!("0::{path}{deleted}\n").into_bytes()
}

/// `/proc/cgroups` content. v2 has a single unified hierarchy; emit the
/// header plus one row per registered controller (hierarchy 0).
pub fn proc_cgroups() -> Vec<u8> {
    let mut s = String::from("#subsys_name\thierarchy\tnum_cgroups\tenabled\n");
    let total = 1 + root().nr_descendants();
    for c in controller::registered() {
        s.push_str(&format!("{}\t0\t{}\t1\n", c.name(), total));
    }
    s.into_bytes()
}

/// Absolute path of a cgroup within the hierarchy (`/` for root): Linux
/// `cgroup_path`.
pub fn cgroup_path(cg: &Arc<Cgroup>) -> String {
    let parts = cgroup_components(cg);
    if parts.is_empty() {
        return "/".to_string();
    }
    let mut s = String::new();
    for part in parts {
        s.push('/');
        s.push_str(&part);
    }
    s
}

fn cgroup_components(cg: &Arc<Cgroup>) -> Vec<String> {
    let mut parts: Vec<String> = Vec::new();
    let mut cur = cg.clone();
    while let Some(p) = cur.parent.clone() {
        parts.push(String::from(cur.name.as_str()));
        cur = p;
    }
    parts.reverse();
    parts
}

// ── Core control files ──────────────────────────────────────────────

/// A fixed `cgroup.*` interface file (as opposed to a controller file).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum CoreFile {
    Controllers,
    SubtreeControl,
    Procs,
    Threads,
    Events,
    Type,
    Stat,
    StatLocal,
    Freeze,
    Kill,
    MaxDepth,
    MaxDescendants,
    /// `cgroup.pressure` — per-cgroup PSI-accounting toggle (Linux
    /// 6.1+, present on every cgroup including the root). NARF stores
    /// the bit so probe writes round-trip; the pressure numbers
    /// themselves are the psi module's scaffold zeroes.
    #[cfg(feature = "cgroup-psi")]
    Pressure,
    CpuStatLocal,
}

impl CoreFile {
    fn file_name(self) -> &'static str {
        match self {
            CoreFile::Controllers => "cgroup.controllers",
            CoreFile::SubtreeControl => "cgroup.subtree_control",
            CoreFile::Procs => "cgroup.procs",
            CoreFile::Threads => "cgroup.threads",
            CoreFile::Events => "cgroup.events",
            CoreFile::Type => "cgroup.type",
            CoreFile::Stat => "cgroup.stat",
            CoreFile::StatLocal => "cgroup.stat.local",
            CoreFile::Freeze => "cgroup.freeze",
            CoreFile::Kill => "cgroup.kill",
            CoreFile::MaxDepth => "cgroup.max.depth",
            CoreFile::MaxDescendants => "cgroup.max.descendants",
            #[cfg(feature = "cgroup-psi")]
            CoreFile::Pressure => "cgroup.pressure",
            CoreFile::CpuStatLocal => "cpu.stat.local",
        }
    }

    fn from_name(name: &str) -> Option<CoreFile> {
        Some(match name {
            "cgroup.controllers" => CoreFile::Controllers,
            "cgroup.subtree_control" => CoreFile::SubtreeControl,
            "cgroup.procs" => CoreFile::Procs,
            "cgroup.threads" => CoreFile::Threads,
            "cgroup.events" => CoreFile::Events,
            "cgroup.type" => CoreFile::Type,
            "cgroup.stat" => CoreFile::Stat,
            "cgroup.stat.local" => CoreFile::StatLocal,
            "cgroup.freeze" => CoreFile::Freeze,
            "cgroup.kill" => CoreFile::Kill,
            "cgroup.max.depth" => CoreFile::MaxDepth,
            "cgroup.max.descendants" => CoreFile::MaxDescendants,
            #[cfg(feature = "cgroup-psi")]
            "cgroup.pressure" => CoreFile::Pressure,
            "cpu.stat.local" => CoreFile::CpuStatLocal,
            _ => return None,
        })
    }

    fn writable(self) -> bool {
        match self {
            CoreFile::SubtreeControl
            | CoreFile::Procs
            | CoreFile::Threads
            | CoreFile::Type
            | CoreFile::Freeze
            | CoreFile::Kill
            | CoreFile::MaxDepth
            | CoreFile::MaxDescendants => true,
            #[cfg(feature = "cgroup-psi")]
            CoreFile::Pressure => true,
            _ => false,
        }
    }
}

/// Whether core file `f` shows. `cgroup.pressure` hides while PSI
/// accounting is switched off (`psi=0`), as Linux's `cgroup_psi_enabled()`
/// hides it.
fn core_file_shown(f: CoreFile) -> bool {
    #[cfg(feature = "cgroup-psi")]
    if f == CoreFile::Pressure {
        return narf_scheduler::psi::enabled();
    }
    let _ = f;
    true
}

/// Core files present in a cgroup. The root omits the per-cgroup
/// affordances (`type`, `events`, `freeze`, `kill`) that v2 only
/// defines for non-root cgroups.
fn core_files_for(cg: &Cgroup) -> &'static [CoreFile] {
    if cg.is_root() {
        &[
            CoreFile::Controllers,
            CoreFile::SubtreeControl,
            CoreFile::Procs,
            CoreFile::Threads,
            CoreFile::Stat,
            CoreFile::MaxDepth,
            CoreFile::MaxDescendants,
            #[cfg(feature = "cgroup-psi")]
            CoreFile::Pressure,
            CoreFile::CpuStatLocal,
        ]
    } else {
        &[
            CoreFile::Type,
            CoreFile::Controllers,
            CoreFile::SubtreeControl,
            CoreFile::Procs,
            CoreFile::Threads,
            CoreFile::Events,
            CoreFile::Freeze,
            CoreFile::Kill,
            CoreFile::Stat,
            CoreFile::StatLocal,
            CoreFile::MaxDepth,
            CoreFile::MaxDescendants,
            #[cfg(feature = "cgroup-psi")]
            CoreFile::Pressure,
            CoreFile::CpuStatLocal,
        ]
    }
}

fn max_str(v: &Option<u64>) -> String {
    match v {
        None => "max\n".to_string(),
        Some(n) => format!("{n}\n"),
    }
}

fn parse_max(text: &str) -> Result<Option<u64>, FsError> {
    let t = text.trim();
    if t == "max" {
        Ok(None)
    } else {
        // Linux stores both limits as non-negative `int` values.
        let value = u64::try_from(parse_int(t)?).map_err(|_| FsError::OutOfRange)?;
        Ok(Some(value))
    }
}

fn report_pid(pid: u64) -> Option<u64> {
    crate::procfs::pid_report(pid)
}

fn resolve_pid(pid: u64) -> Option<u64> {
    crate::procfs::pid_resolve(pid)
}

/// One line per id as the reader's namespace names it, skipping ids it cannot
/// see. Never a `0`: Linux lists only tasks with a pid in the reader's
/// namespace (`cgroup_procs_show` → `task_pid_vnr`, which a reader that
/// cannot see the task gets as 0 — and Linux skips those), and a `0` read
/// back by a shell is `kill -9 0`, the caller's own process group.
fn render_visible_ids(ids: &[u64]) -> String {
    let mut s = String::new();
    for &id in ids {
        if let Some(visible) = report_pid(id).filter(|&visible| visible != 0) {
            s.push_str(&visible.to_string());
            s.push('\n');
        }
    }
    s
}

/// Member processes of `cg` and of its threaded descendants: the processes
/// a domain's `cgroup.procs` lists.
fn thread_subtree_members(cg: &Arc<Cgroup>, out: &mut BTreeSet<u64>) {
    out.extend(ids_in(&cg.members));
    for below in cg.descendants_through(Cgroup::is_threaded) {
        out.extend(ids_in(&below.members));
    }
}

/// Linux `cgroup_procs_write_start`: the task that a write to `cgroup.procs` or
/// `cgroup.threads` names, as the outer id that membership is kept by. `0` is the
/// writer itself (`caller`), any other number a pid in the writer's namespace:
/// `ESRCH` in every namespace if nobody has it, and `EINVAL` if it is not a
/// number that a pid can be. A process that has exited counts until it is reaped.
///
/// A kernel task whose CPUs are the kernel's decision (`PF_NO_SETAFFINITY`), one
/// bound to a CPU or a workqueue worker, does not leave the root cgroup, where a
/// cpuset could not confine it (`EINVAL`). Kernel tasks have no pid and are known
/// by their scheduler id only, so an id that names a process or a thread of one is
/// not looked up as such.
fn named_task(text: &str, caller: impl FnOnce() -> Option<u64>) -> Result<u64, FsError> {
    let text = text.trim();
    if crate::fsopts::kstrtoint(text, 0) == Some(0) {
        return caller().ok_or(FsError::InvalidData);
    }
    let number = crate::fsopts::kstrtou64(text, 0).ok_or(FsError::InvalidData)?;
    let id = resolve_pid(number);
    if let Some(id) = id.filter(|&id| names_a_process(id) || is_exiting(id)) {
        return Ok(id);
    }
    let is_bound = |id| narf_scheduler::task_affinity_is_bound(narf_scheduler::TaskId(id));
    if i32::try_from(number).is_err() || id.is_some_and(is_bound) {
        Err(FsError::InvalidData)
    } else {
        Err(FsError::NoSuchProcess)
    }
}

/// `kstrtoint(strstrip(buf), 0, &value)`: `ERANGE` for a number that no `int`
/// holds, `EINVAL` for what is no number.
fn parse_int(text: &str) -> Result<i32, FsError> {
    let text = text.trim();
    let digits = text.strip_prefix('-').unwrap_or(text);
    match crate::fsopts::kstrtoint(text, 0) {
        Some(value) => Ok(value),
        None if crate::fsopts::kstrtou64(digits, 0).is_some() => Err(FsError::OutOfRange),
        None => Err(FsError::InvalidData),
    }
}

/// The value of a file that takes 0 or 1; another number is `ERANGE`.
fn parse_switch(text: &str) -> Result<bool, FsError> {
    match parse_int(text)? {
        0 => Ok(false),
        1 => Ok(true),
        _ => Err(FsError::OutOfRange),
    }
}

/// Whether `id` is that of a process or of a thread of one.
pub(crate) fn names_a_process(id: u64) -> bool {
    // One lock at a time.
    let placed = { TASK_CGROUP.lock().contains_key(&id) };
    let thread = process_of_thread(id).is_some();
    placed || thread || narf_scheduler::cgroup::task_id_for_process(id).is_some()
}

/// `cgroup.threads` write: move one thread (Linux `__cgroup_procs_write`
/// with `threadgroup=false`). The thread may only move within its threaded
/// domain; moving the leader moves just the leader. `itself` says that the thread is
/// the one that writes, which neither forks nor exits meanwhile
/// (`CGRP_ATTACH_LOCK_NONE`).
fn write_thread(dst: &Arc<Cgroup>, tid: u64, mover: &Mover, itself: bool) -> Result<(), FsError> {
    if tid == 0 {
        return Err(FsError::InvalidData);
    }
    let leader = TASK_CGROUP.lock().contains_key(&tid);
    let tgid = if leader {
        tid
    } else {
        // A process that is in no cgroup yet: `tid` is its leader's.
        process_of_thread(tid).unwrap_or(tid)
    };
    move_from_where_it_is(|| {
        let process = task_cgroup(tgid);
        let src = if tgid == tid {
            process.clone().unwrap_or_else(root)
        } else {
            thread_cgroup_of(tid, tgid)
        };
        mover.may_migrate(&src, dst)?;
        let _attach = (!itself).then(|| Attach::process(tgid));
        vet_migration_dst(dst)?;
        if !Arc::ptr_eq(&threaded_domain(&src), &threaded_domain(dst)) {
            return Err(FsError::Unsupported.into());
        }
        if is_exiting(tid) {
            Ok(())
        } else if tgid == tid {
            move_process(tid, process.as_ref(), dst)
        } else {
            place_thread(tid, tgid, Some(&src), dst, None)
        }
    })
}

/// `cgroup_stat_show`.
fn render_stat(cg: &Arc<Cgroup>) -> String {
    use core::fmt::Write as _;
    // In how many cgroups from this one down each controller is on.
    let mut on = [0_u64; SUBSYS.len()];
    let mut count = |cg: &Cgroup| {
        let states = cg.ctrl_state.lock();
        for (on, name) in on.iter_mut().zip(SUBSYS) {
            if name == "perf_event" || states.contains_key(name) {
                *on += 1;
            }
        }
    };
    count(cg);
    for (seen, below) in cg.descendants().enumerate() {
        count(&below);
        if seen % STEP == STEP - 1 {
            rest();
        }
    }
    let is_there = |name: &str| name == "perf_event" || controller::find(name).is_some();
    let mut text = format!("nr_descendants {}\n", cg.nr_descendants());
    for (name, on) in SUBSYS
        .into_iter()
        .zip(on)
        .filter(|(name, _)| is_there(name))
    {
        let _ = writeln!(text, "nr_subsys_{name} {on}");
    }
    // Of a cgroup that was removed nobody asks.
    let refs = cg.pin();
    let dying = refs.as_ref().map_or(0, |refs| refs.dying_descendants());
    let _ = writeln!(text, "nr_dying_descendants {dying}");
    for (subsys, name) in SUBSYS.into_iter().enumerate() {
        if is_there(name) {
            let dying = refs.as_ref().map_or(0, |refs| refs.dying_subsys(subsys));
            let _ = writeln!(text, "nr_dying_subsys_{name} {dying}");
        }
    }
    text
}

fn render_core(cg: &Arc<Cgroup>, f: CoreFile) -> String {
    match f {
        CoreFile::Controllers => {
            let names = cg.available_controllers();
            if names.is_empty() {
                String::new()
            } else {
                let mut s = names.join(" ");
                s.push('\n');
                s
            }
        }
        CoreFile::SubtreeControl => {
            let g = cg.enabled.lock();
            if g.is_empty() {
                String::new()
            } else {
                let mut v: Vec<&str> = g.iter().copied().collect();
                v.sort_unstable();
                let mut s = v.join(" ");
                s.push('\n');
                s
            }
        }
        CoreFile::Procs => {
            // Members are outer ProcessIds; report them in the READER's PID
            // namespace and drop any not visible there (namespace isolation).
            // Every process of a threaded subtree belongs to its thread
            // root, so a thread root lists the processes whose leaders sit
            // in its threaded descendants too (`CSS_TASK_ITER_THREADED`).
            // Reading a threaded cgroup's own `cgroup.procs` is refused in
            // `read` before rendering.
            let mut members = BTreeSet::new();
            thread_subtree_members(cg, &mut members);
            // One that exited is not here, but for as long as others of its threads go
            // on (`css_task_iter_advance`).
            let members: Vec<u64> = (members.into_iter())
                .filter(|&pid| !is_exiting(pid))
                .collect();
            render_visible_ids(&members)
        }
        CoreFile::Threads => {
            // Every thread in this cgroup itself: leaders (whose tid is
            // their pid) and the other threads placed here. Tids are
            // reported in the reader's namespace like pids. None that exited is
            // here, the main thread of a process that goes on without it included.
            let mut ids = BTreeSet::new();
            ids.extend(ids_in(&cg.members));
            ids.extend(ids_in(&cg.threads));
            let ids: Vec<u64> = (ids.into_iter())
                .filter(|&tid| !is_exiting(tid) && !cg.freezer.is_leader_gone(tid))
                .collect();
            render_visible_ids(&ids)
        }
        CoreFile::Events => {
            // `frozen` says that all in it have stopped (`CGRP_FROZEN`), whichever
            // level asked for it — what systemd's freezer waits for.
            let populated = u8::from(cg.populated());
            let frozen = u8::from(cg.freezer.is_frozen());
            format!("populated {populated}\nfrozen {frozen}\n")
        }
        CoreFile::Type => cg.cgroup_type().as_str().to_string(),
        CoreFile::Stat => render_stat(cg),
        CoreFile::StatLocal => format!("frozen_usec {}\n", cg.freezer.frozen_usec()),
        CoreFile::Freeze => format!("{}\n", u8::from(cg.freezer.is_asked())),
        CoreFile::Kill => "0\n".to_string(),
        CoreFile::MaxDepth => max_str(&cg.max_depth.lock()),
        CoreFile::MaxDescendants => max_str(&cg.max_descendants.lock()),
        #[cfg(feature = "cgroup-psi")]
        CoreFile::Pressure => {
            format!("{}\n", u8::from(cg.psi_enabled.load(Ordering::Acquire)))
        }
        // Linux's cpu.stat.local reports the local (rather than
        // hierarchical) CFS throttle time: this level's own cpu.max
        // quota-group counter.
        CoreFile::CpuStatLocal => {
            #[cfg(feature = "cgroup-cpu")]
            let throttled = snapshot_ctrl_state(cg, "cpu")
                .map(|state| cpu::state_throttled_usec(&state))
                .unwrap_or(0);
            #[cfg(not(feature = "cgroup-cpu"))]
            let throttled = 0;
            format!("throttled_usec {throttled}\n")
        }
    }
}

fn store_core(cg: &Arc<Cgroup>, f: CoreFile, buf: &[u8], mover: &Mover) -> Result<usize, FsError> {
    let text = core::str::from_utf8(buf).map_err(|_| FsError::InvalidData)?;
    // `kernfs_get_active`: a file that is still open does nothing any more once
    // `rmdir` removed its cgroup.
    if !cg.is_online() {
        return Err(FsError::NoDevice);
    }
    match f {
        CoreFile::Procs => {
            // Linux: writing "0" moves the writing process itself — the
            // form systemd's cg_attach uses to place PID 1.
            let id = named_task(text, caller_pid)?;
            // A non-leader tid names its whole thread group, as Linux's
            // `cgroup_procs_write_start` takes `group_leader`.
            let pid = process_of_thread(id).unwrap_or(id);
            place(pid, cg, |src| mover.may_migrate(src, cg))?;
            Ok(buf.len())
        }
        CoreFile::Threads => {
            // "0" names the writing thread.
            let itself = crate::fsopts::kstrtoint(text.trim(), 0) == Some(0);
            let tid = named_task(text, || {
                Some(crate::procfs::current_tid())
                    .filter(|&tid| tid != 0)
                    .and_then(resolve_pid)
                    .or_else(caller_pid)
            })?;
            write_thread(cg, tid, mover, itself)?;
            Ok(buf.len())
        }
        CoreFile::SubtreeControl => {
            store_subtree_control(cg, text)?;
            Ok(buf.len())
        }
        CoreFile::Freeze => {
            freezer::freeze(cg, parse_switch(text)?);
            Ok(buf.len())
        }
        CoreFile::Kill => {
            if !parse_switch(text)? {
                return Err(FsError::OutOfRange);
            }
            if cg.is_threaded() {
                return Err(FsError::Unsupported);
            }
            kill_subtree(cg);
            Ok(buf.len())
        }
        CoreFile::Type => {
            if text.trim() == "threaded" {
                enable_threaded(cg)?;
                Ok(buf.len())
            } else {
                Err(FsError::InvalidData)
            }
        }
        CoreFile::MaxDepth => {
            *cg.max_depth.lock() = parse_max(text)?;
            Ok(buf.len())
        }
        CoreFile::MaxDescendants => {
            *cg.max_descendants.lock() = parse_max(text)?;
            Ok(buf.len())
        }
        #[cfg(feature = "cgroup-psi")]
        CoreFile::Pressure => {
            let want = parse_switch(text)?;
            if cg.psi_enabled.swap(want, Ordering::AcqRel) != want {
                psi::republish_subtree(cg);
            }
            Ok(buf.len())
        }
        CoreFile::Controllers
        | CoreFile::Events
        | CoreFile::Stat
        | CoreFile::StatLocal
        | CoreFile::CpuStatLocal => Err(FsError::ReadOnly),
    }
}

/// Linux `cgroup_enable_threaded`: the one writable `cgroup.type`
/// transition, "threaded". The cgroup joins its parent's threaded domain,
/// which must be a valid domain able to anchor a threaded subtree.
fn enable_threaded(cg: &Arc<Cgroup>) -> Result<(), FsError> {
    if cg.is_threaded() {
        return Ok(());
    }
    let parent = cg.parent.as_ref().ok_or(FsError::Unsupported)?;
    // No task comes in between the look for tasks and the switch: a move and a
    // `CLONE_INTO_CGROUP` wait for `CGROUP_MUTEX`, and there is nobody who could fork.
    // So there are no tasks to migrate, and forks go on (`CGRP_ATTACH_LOCK_NONE`).
    // A populated cgroup, or one distributing a domain controller, cannot
    // switch.
    if cg.populated()
        || cg
            .enabled
            .lock()
            .iter()
            .any(|name| !is_threaded_controller(name))
    {
        return Err(FsError::Unsupported);
    }
    let dom = threaded_domain(parent);
    if !dom.is_valid_domain() || !dom.can_be_thread_root() {
        return Err(FsError::Unsupported);
    }
    cg.threaded.store(true, Ordering::Release);
    // `cgroup_apply_control`: a threaded cgroup keeps only threaded
    // controllers; its domain controller states go offline.
    let removed: Vec<(&'static str, TcbArc<dyn ControllerState>)> =
        mutate_ctrl_state(cg, |states| {
            let names: Vec<&'static str> = states
                .keys()
                .copied()
                .filter(|name| !is_threaded_controller(name))
                .collect();
            names
                .into_iter()
                .filter_map(|name| states.remove(name).map(|state| (name, state)))
                .collect()
        });
    for (name, state) in removed {
        go_offline(name, &state);
    }
    Ok(())
}

/// `kill_css`: `state` is what the controller `name` had for a cgroup that was removed, or
/// that it was turned off for. The state counts as dying until nobody refers to it.
fn go_offline(name: &str, state: &TcbArc<dyn ControllerState>) {
    let css = dying::kill(state);
    // Pages still charged to a memory cgroup keep uncharging it, and those above it,
    // until they are freed.
    #[cfg(feature = "cgroup-memory")]
    if name == "memory" {
        memory::offline_memcg(state, css);
        return;
    }
    let _ = (name, css);
}

/// Linux `cgroup_vet_subtree_control_enable`: may `cg` start distributing
/// the newly enabled controllers `enable`?
fn vet_subtree_control_enable(cg: &Arc<Cgroup>, enable: &[&'static str]) -> Result<(), FsError> {
    if enable.is_empty() {
        return Ok(());
    }
    if !threaded_domain(cg).is_valid_domain() {
        return Err(FsError::Unsupported);
    }
    if cg.is_mixable() {
        return Ok(());
    }
    if enable.iter().any(|name| !is_threaded_controller(name)) {
        // Domain controllers cannot be enabled inside a thread subtree.
        if cg.is_thread_root() || cg.is_threaded() {
            return Err(FsError::Unsupported);
        }
    } else if cg.can_be_thread_root() || cg.is_threaded() {
        // Threaded controllers handle internal competition and are always
        // allowed in a (prospective) thread subtree.
        return Ok(());
    }
    // No-internal-process constraint: a cgroup holding tasks cannot start
    // distributing resources to children.
    if cg.has_tasks() {
        return Err(FsError::Busy);
    }
    Ok(())
}

/// Where the thread `tid` is; `None` once it has exited.
fn placement(tid: u64) -> Option<Arc<Cgroup>> {
    // One lock at a time.
    let own = { THREAD_CGROUP.lock().get(&tid).cloned() };
    own.or_else(|| TASK_CGROUP.lock().get(&tid).cloned())
}

/// Parse and apply a `cgroup.subtree_control` write: `+ctrl`/`-ctrl`
/// tokens. A controller can only be enabled if it is available to this
/// cgroup (in `cgroup.controllers`). Toggling propagates the controller
/// state onto/off existing children, with the tasks that they have
/// (`cgroup_update_dfl_csses`): from then on the controller counts and governs
/// them where its nearest state is now.
fn store_subtree_control(cg: &Arc<Cgroup>, text: &str) -> Result<(), FsError> {
    let available: BTreeSet<&'static str> = cg.available_controllers().into_iter().collect();
    // Validate the whole write first (atomic: reject without applying).
    // Linux resolves repeated operations in input order: the final token for
    // a controller wins ("-cpu +cpu" enables, "+cpu -cpu" disables).
    let mut changes: BTreeMap<&'static str, bool> = BTreeMap::new();
    for tok in text.split_whitespace() {
        let (sign, name) = tok.split_at(1.min(tok.len()));
        let canon = controller::find(name)
            .map(|controller| controller.name())
            .ok_or(FsError::InvalidData)?;
        match sign {
            "+" => {
                if !available.contains(canon) {
                    return Err(FsError::NotFound);
                }
                changes.insert(canon, true);
            }
            "-" => {
                // A known controller which is not enabled here is a no-op.
                changes.insert(canon, false);
            }
            _ => return Err(FsError::InvalidData),
        }
    }

    let as_it_is = {
        let enabled = cg.enabled.lock();
        changes
            .iter()
            .all(|(name, &enable)| enable == enabled.contains(name))
    };
    if as_it_is {
        return Ok(());
    }

    let maker = Mover::current().fsids();
    let newly_enabled: Vec<&'static str> = {
        let enabled = cg.enabled.lock();
        changes
            .iter()
            .filter(|&(name, &enable)| enable && !enabled.contains(name))
            .map(|(&name, _)| name)
            .collect()
    };
    vet_subtree_control_enable(cg, &newly_enabled)?;

    let (mut on, mut off) = (Vec::new(), Vec::new());
    // `children` before `enabled`, as `mkdir` takes them. A child that is made
    // from here on starts with what `enabled` says.
    let mut below: Vec<Arc<Cgroup>> = Vec::new();
    {
        // Room for them all, made with the lock free.
        let children =
            narf_lib::sync::lock_with_room(|| cg.children.lock(), &mut below, |c| c.len());
        let mut enabled = cg.enabled.lock();
        // Linux refuses to withdraw a controller while a child still delegates
        // it to its own descendants. Otherwise that child would advertise an
        // enabled controller which is no longer available from its parent.
        for (&name, &enable) in &changes {
            if !enable
                && enabled.contains(name)
                && children
                    .values()
                    .any(|child| child.enabled.lock_nested(1).contains(name))
            {
                return Err(FsError::Busy);
            }
        }
        for (name, enable) in changes {
            if enable && enabled.insert(name) {
                on.push(name);
            } else if !enable && enabled.remove(name) {
                off.push(name);
            }
        }
        below.extend(children.values().cloned());
    }

    // No task comes, goes or is being made meanwhile, nor is any moved: each
    // state hears of each task once. That takes as long as there are tasks, a few at
    // a time, and the controllers' callbacks run with no lock of the tree held.
    // Without a task below nobody has to wait: none comes in while `CGROUP_MUTEX` is
    // held (`cgroup_update_dfl_csses`).
    let has_tasks = below.iter().any(|child| child.populated());
    let _attach = has_tasks.then(Attach::everybody);
    for name in on {
        let Some(ctrl) = controller::find(name) else {
            continue;
        };
        let parent_cs = snapshot_ctrl_state(cg, name);
        for child in &below {
            // A threaded child only takes threaded controllers (the mixable
            // root can distribute both kinds).
            if child.is_threaded() && !is_threaded_controller(name) {
                continue;
            }
            let state = ctrl.new_state(parent_cs.clone());
            if let Some(css) = state.css() {
                css.link(name, child.pin(), parent_cs.as_ref().and_then(css_of));
                css.bind(&child.me);
            }
            child.add_files(state.files(), maker);
            mutate_ctrl_state(child, |states| {
                states.get_or_insert_with(name, || state.clone());
            });
            for_each_task_below(child, |tid| state.on_enable(tid));
        }
    }
    for name in off {
        for child in &below {
            let Some(state) = mutate_ctrl_state(child, |states| states.remove(name)) else {
                continue;
            };
            go_offline(name, &state);
            // The levels above have the tasks alone from now on.
            for_each_task_below(child, |tid| state.on_disable(tid));
        }
    }
    Ok(())
}

// ── Freeze / kill (delegated to the signal subsystem) ───────────────

/// Hooks the userspace crate installs at boot so cgroupfs can freeze /
/// thaw threads and kill processes. filesystem cannot depend on userspace,
/// so this is the standard NARF fn-pointer indirection. The freeze hook is
/// Linux's `cgroup_freeze_task` and takes ONE thread's Linux tid (a
/// leader's tid is its pid): a threaded subtree can freeze some threads of
/// a process and not the others.
type FreezeHook = fn(tid: u64, freeze: bool);
type KillHook = fn(pid: u64);

static FREEZE_HOOK: IrqSafeSpinLock<Option<FreezeHook>> = IrqSafeSpinLock::new(None);
static KILL_HOOK: IrqSafeSpinLock<Option<KillHook>> = IrqSafeSpinLock::new(None);

/// Install the freeze hook (the per-thread cgroup freezer trap).
pub fn install_freeze_hook(h: FreezeHook) {
    *FREEZE_HOOK.lock() = Some(h);
}

/// Test seam: put `h` in place of the freeze hook and return the one it
/// replaces, so a smoke can record the calls and then restore it.
#[doc(hidden)]
pub fn __test_swap_freeze_hook(h: Option<FreezeHook>) -> Option<FreezeHook> {
    core::mem::replace(&mut *FREEZE_HOOK.lock(), h)
}

/// Test seam: what the timer of [`Cgroup::notify_file`] does, for files that are due.
#[doc(hidden)]
pub fn __test_tell_the_late() {
    notify::tell_the_late();
}

/// Test seam: what a worker does after an event of a memory cgroup.
#[cfg(feature = "cgroup-memory")]
#[doc(hidden)]
pub fn __test_tell_of_memory_events() {
    memory_notify::tell();
}

/// Install the kill hook (SIGKILL delivery).
pub fn install_kill_hook(h: KillHook) {
    *KILL_HOOK.lock() = Some(h);
}

/// Collect every member pid in `cg`'s subtree.
fn subtree_pids(cg: &Arc<Cgroup>, out: &mut Vec<u64>) {
    out.extend(ids_in(&cg.members));
    for below in cg.descendants() {
        out.extend(ids_in(&below.members));
    }
}

/// A thread moved from `src`, if it was anywhere, into `dst`:
/// `cgroup_freezer_migrate_task` freezes or thaws it when one of the two is to be
/// frozen.
fn freeze_on_move(tid: u64, src: Option<&Arc<Cgroup>>, dst: &Arc<Cgroup>) {
    if dst.freezer.is_freezing() || src.is_some_and(|src| src.freezer.is_freezing()) {
        freezer::tell(tid);
    }
}

/// Is the thread `tid` of process `tgid` (`tid == tgid` for a leader) in
/// a cgroup that is to be frozen?
pub fn thread_frozen(tid: u64, tgid: u64) -> bool {
    thread_cgroup_of(tid, tgid).freezer.is_freezing()
}

/// `cgroup.kill` — SIGKILL every process in the subtree, and every one that a
/// fork is about to put there. Either the list has the child, or the fork sees
/// that the count moved ([`Fork::is_killed`]).
fn kill_subtree(cg: &Arc<Cgroup>) {
    cg.kill_seq.fetch_add(1, Ordering::AcqRel);
    for below in cg.descendants() {
        below.kill_seq.fetch_add(1, Ordering::AcqRel);
    }
    let hook = *KILL_HOOK.lock();
    if let Some(kill) = hook {
        for_each_id(&cg.members, kill);
        for below in cg.descendants() {
            for_each_id(&below.members, kill);
        }
    }
}

// ── Attribute file ──────────────────────────────────────────────────

/// The permission bits of a file that can be read and written, before a chmod.
const WRITABLE_ATTR_PERMS: u16 = 0o644;

/// Identifies which file a `CgroupAttrFile` is: a fixed core file, or a
/// controller-owned file (`controller name`, `file name`).
#[derive(Clone, Debug)]
enum FileKind {
    Core(CoreFile),
    Ctrl(&'static str, &'static str),
    /// The base `cpu.stat` — a core v2 file present in EVERY cgroup
    /// (root included) even when the cpu controller is not enabled
    /// there (Linux `cgroup_base_files`). systemd reads it for
    /// `CPUUsageNSec=` on any unit cgroup. When the cpu controller IS
    /// active on the cgroup, its richer `cpu.stat` takes precedence
    /// (see `CgroupDir::lookup`).
    CpuStatBase,
}

/// Render the base `cpu.stat` (no cpu controller on this cgroup):
/// aggregate usage of every member process in the subtree. Without the
/// `cgroup-cpu` feature there is no scheduler accounting seam, so the
/// well-formed zero shape is reported.
fn render_cpu_stat_base(cg: &Arc<Cgroup>) -> String {
    let usage: u64;
    let forced_idle: u64;
    #[cfg(feature = "cgroup-cpu")]
    {
        let mut pids = Vec::new();
        subtree_pids(cg, &mut pids);
        usage = cpu::members_usage_usec(&pids);
        forced_idle = cpu::members_forced_idle_usec(&pids);
    }
    #[cfg(not(feature = "cgroup-cpu"))]
    {
        let _ = cg;
        usage = 0;
        forced_idle = 0;
    }
    format!(
        "usage_usec {usage}\nuser_usec 0\nsystem_usec 0\ncore_sched.force_idle_usec {forced_idle}\n"
    )
}

impl FileKind {
    fn is_events(&self) -> bool {
        matches!(
            self,
            FileKind::Core(CoreFile::Events)
                | FileKind::Ctrl(
                    _,
                    "pids.events"
                        | "pids.events.local"
                        | "memory.events"
                        | "memory.events.local"
                        | "memory.swap.events"
                        | "hugetlb.2MB.events"
                        | "hugetlb.2MB.events.local"
                        | "hugetlb.1GB.events"
                        | "hugetlb.1GB.events.local"
                        | "cpuset.cpus.partition"
                )
        )
    }

    /// Whether a file of [`Self::is_events`] can be written too.
    fn is_written(&self) -> bool {
        matches!(self, FileKind::Ctrl(_, "cpuset.cpus.partition"))
    }

    /// How often the file of `cg` changed, if it is one that tells of it.
    fn generation(&self, cg: &Cgroup) -> u64 {
        let name = match self {
            FileKind::Ctrl(_, file) => *file,
            _ => "cgroup.events",
        };
        let files = cg.event_files.lock();
        files.get(name).map_or(0, |file| file.generation)
    }
}

struct CgroupAttrFile {
    cg: Arc<Cgroup>,
    kind: FileKind,
    ino: u64,
    /// For `cgroup.events` and the event files of controllers: the change
    /// generation this fd has observed. Captured at open ([`FileKind::generation`])
    /// and re-synced on every read; `poll_readiness` reports `POLLPRI` while the live
    /// one is ahead of it. Unused (and untouched) for every other file.
    seen_gen: AtomicU64,
    /// Who opened the file for writing (`file->f_cred` and `ctx->ns`). `None`
    /// for one that was only looked up.
    opener: Option<Mover>,
}

impl CgroupAttrFile {
    /// Open a fresh view, capturing the cgroup's current `cgroup.events`
    /// generation so this fd starts level with the live state (no
    /// spurious POLLPRI on the first poll after open).
    fn open(cg: Arc<Cgroup>, kind: FileKind) -> TcbArc<dyn FileOps> {
        let seen_gen = AtomicU64::new(kind.generation(&cg));
        let name = match &kind {
            FileKind::Core(file) => file.file_name(),
            FileKind::Ctrl(_, file) => file,
            FileKind::CpuStatBase => "cpu.stat",
        };
        let ino = cg.attr_ino(name);
        TcbArc::new(CgroupAttrFile {
            cg,
            kind,
            ino,
            seen_gen,
            opener: None,
        })
    }

    /// True for a file with edge-poll semantics: `cgroup.events`, the event files of
    /// controllers, and `cpuset.cpus.partition`.
    fn is_events(&self) -> bool {
        self.kind.is_events()
    }
}

impl CgroupAttrFile {
    /// `kernfs_get_active`: a file that is still open is none any more once its cgroup was
    /// removed, or its controller turned off.
    fn is_there(&self) -> bool {
        self.cg.is_online()
            && match &self.kind {
                FileKind::Ctrl(ctrl, _) => self.cg.ctrl_state.lock().contains_key(ctrl),
                _ => true,
            }
    }

    fn content(&self) -> String {
        match &self.kind {
            FileKind::Core(f) => render_core(&self.cg, *f),
            FileKind::Ctrl(ctrl, file) => snapshot_ctrl_state(&self.cg, ctrl)
                .map(|s| s.read(file))
                .unwrap_or_default(),
            FileKind::CpuStatBase => render_cpu_stat_base(&self.cg),
        }
    }

    fn is_writable(&self) -> bool {
        match &self.kind {
            FileKind::Core(f) => f.writable(),
            FileKind::Ctrl(ctrl, file) => snapshot_ctrl_state(&self.cg, ctrl)
                .map(|s| s.writable(file))
                .unwrap_or(false),
            FileKind::CpuStatBase => false,
        }
    }
}

impl FileOps for CgroupAttrFile {
    // Per-file ownership. The FileOps default is `Unsupported`, which is
    // what made `cg_set_access()` fail: it chowns cgroup.procs /
    // cgroup.subtree_control / cgroup.threads one by one after the
    // directory, so a rejected file chown aborts delegation and
    // `systemd --user` exits 219/EXIT_CGROUP.
    fn owners(&self) -> (u32, u32) {
        self.cg.attr_owners(self.ino)
    }

    fn set_owners<'a>(&'a self, uid: u32, gid: u32) -> FsFuture<'a, ()> {
        self.cg.file_owners.lock().insert(self.ino, (uid, gid));
        Box::pin(async { Ok(()) })
    }

    /// `cgroup_file_open`: what a write may do is decided by who opened the
    /// file, not by who holds it at the time.
    fn open_instance_checked(&self, write: bool) -> Result<Option<TcbArc<dyn FileOps>>, FsError> {
        if !write {
            return Ok(None);
        }
        Ok(Some(TcbArc::new(CgroupAttrFile {
            cg: self.cg.clone(),
            kind: self.kind.clone(),
            ino: self.ino,
            seen_gen: AtomicU64::new(self.seen_gen.load(Ordering::Acquire)),
            opener: Some(Mover::current()),
        })))
    }

    // chmod on a cgroup attribute file. Linux backs these with kernfs, whose
    // `kernfs_iop_setattr` accepts mode changes; the `Unsupported` default
    // made systemd's `fchmod_and_chown()` fail before it ever chowned.
    fn set_perms<'a>(&'a self, perms: u16) -> FsFuture<'a, ()> {
        self.cg.file_modes.lock().insert(self.ino, perms & 0o7777);
        Box::pin(async { Ok(()) })
    }

    fn set_xattr<'a>(&'a self, name: &'a str, value: &'a [u8], flags: u32) -> FsFuture<'a, ()> {
        let set = self.cg.set_xattr(self.ino, name, value, flags);
        Box::pin(async move { set })
    }

    fn get_xattr<'a>(&'a self, name: &'a str) -> FsFuture<'a, Vec<u8>> {
        let value = self.cg.xattr(self.ino, name);
        Box::pin(async move { value })
    }

    fn list_xattr<'a>(&'a self) -> FsFuture<'a, Vec<u8>> {
        let names = self.cg.xattr_names(self.ino);
        Box::pin(async move { Ok(names) })
    }

    fn remove_xattr<'a>(&'a self, name: &'a str) -> FsFuture<'a, ()> {
        let removed = self.cg.remove_xattr(self.ino, name);
        Box::pin(async move { removed })
    }

    fn ino(&self) -> u64 {
        self.ino
    }

    fn inode_attrs(&self) -> crate::InodeAttrs {
        crate::InodeAttrs {
            dev: cgroup_dev(),
            ..Default::default()
        }
    }

    fn read<'a>(&'a self, offset: u64, buf: &'a mut [u8]) -> FsFuture<'a, usize> {
        // Reading `cgroup.events` consumes the pending edge: re-sync this
        // fd's observed generation to the live one so `poll_readiness`
        // stops reporting POLLPRI until the next transition. Snapshot the
        // gen before rendering so a transition racing the read leaves the
        // fd one generation behind (POLLPRI stays set) rather than
        // silently swallowing the edge.
        if self.is_events() {
            let gen = self.kind.generation(&self.cg);
            self.seen_gen.store(gen, Ordering::Release);
        }
        if !self.is_there() {
            return Box::pin(async { Err(FsError::NoDevice) });
        }
        // Linux `cgroup_procs_start`: processes of a threaded subtree belong
        // to its thread root, so a threaded cgroup's `cgroup.procs` read is
        // EOPNOTSUPP.
        if matches!(self.kind, FileKind::Core(CoreFile::Procs)) && self.cg.is_threaded() {
            return Box::pin(async move { Err(FsError::Unsupported) });
        }
        let content = self.content();
        Box::pin(async move {
            let bytes = content.as_bytes();
            let start = offset as usize;
            if start >= bytes.len() {
                return Ok(0);
            }
            let slice = &bytes[start..];
            let n = slice.len().min(buf.len());
            buf[..n].copy_from_slice(&slice[..n]);
            Ok(n)
        })
    }

    fn write<'a>(&'a self, offset: u64, buf: &'a [u8]) -> FsFuture<'a, usize> {
        self.write_with_options(offset, buf, WriteOptions::default())
    }

    fn write_with_options<'a>(
        &'a self,
        _offset: u64,
        buf: &'a [u8],
        options: WriteOptions,
    ) -> FsFuture<'a, usize> {
        let name = match &self.kind {
            FileKind::Core(f) => f.file_name(),
            FileKind::Ctrl(_, file) => file,
            FileKind::CpuStatBase => "cpu.stat",
        };
        let opener = self.opener.clone().unwrap_or_else(Mover::current);
        Box::pin(async move {
            if buf.is_empty() {
                return Ok(0);
            }
            root_flags::check_file_write(opener.ns(), &self.cg, name)?;
            // The other controllers keep their settings consistent themselves.
            let _one_at_a_time = match &self.kind {
                FileKind::Core(_) | FileKind::Ctrl("cpu" | "cpuset", _) => {
                    Some(CGROUP_MUTEX.lock().await)
                }
                _ => None,
            };
            if !self.is_there() {
                return Err(FsError::NoDevice);
            }
            match &self.kind {
                FileKind::Core(f) => store_core(&self.cg, *f, buf, &opener),
                FileKind::Ctrl(ctrl, file) => {
                    let state = snapshot_ctrl_state(&self.cg, ctrl).ok_or(FsError::NoDevice)?;
                    if options.nonblocking {
                        state.write_nonblocking(file, buf)?;
                    } else {
                        state.write(file, buf)?;
                    }
                    Ok(buf.len())
                }
                FileKind::CpuStatBase => Err(FsError::ReadOnly),
            }
        })
    }

    fn stat(&self) -> Stat {
        let perms = self.cg.file_modes.lock().get(&self.ino).copied();
        let perms = perms.unwrap_or_else(|| match &self.kind {
            // Linux exposes these command files as write-only.
            FileKind::Core(CoreFile::Kill) | FileKind::Ctrl(_, "memory.reclaim") => 0o200,
            _ if self.is_writable() => WRITABLE_ATTR_PERMS,
            _ => 0o444,
        });
        Stat {
            // cgroupfs is kernfs-backed on Linux; virtual attribute files
            // report st_size == 0 regardless of their current rendered text.
            size: 0,
            blocks: 0,
            mode: Mode {
                file_type: FileType::File,
                perms,
            },
            mtime_cycles: 0,
        }
    }

    /// `cgroup.events` is the one cgroupfs file with edge-poll
    /// semantics: it is always readable (POLLIN — like any regular
    /// file) and additionally reports POLLPRI while a reported field
    /// (`populated` / `frozen`) has changed since this fd last read it.
    /// systemd waits on POLLPRI here to learn a cgroup emptied. Every
    /// other cgroupfs file uses the always-ready default.
    fn poll_readiness(&self) -> u32 {
        if !self.is_events() {
            return POLL_IN | crate::POLL_OUT;
        }
        let live = self.kind.generation(&self.cg);
        let seen = self.seen_gen.load(Ordering::Acquire);
        let ready = if self.kind.is_written() {
            POLL_IN | crate::POLL_OUT
        } else {
            POLL_IN
        };
        if live != seen {
            ready | POLL_PRI
        } else {
            ready
        }
    }

    /// `kernfs_generic_poll`: `poll_wait(.., &on->poll, ..)` then the
    /// generation compare. Every other cgroupfs file is constant-ready and
    /// queues nothing.
    fn arm_readiness(
        &self,
        id: u64,
        interest: u32,
        waker: &core::task::Waker,
    ) -> Option<core::task::Poll<u32>> {
        if self.is_events() {
            return Some(
                self.cg
                    .events_wait
                    .arm(id, interest, waker, || self.poll_readiness()),
            );
        }
        Some(match self.poll_readiness() & interest {
            0 => core::task::Poll::Pending,
            ready => core::task::Poll::Ready(ready),
        })
    }

    fn arm_readiness_persistent(
        &self,
        id: u64,
        interest: u32,
        waker: &core::task::Waker,
    ) -> Option<u32> {
        if self.is_events() {
            return Some(
                self.cg
                    .events_wait
                    .arm_persistent(id, interest, waker, || self.poll_readiness()),
            );
        }
        Some(self.poll_readiness() & interest)
    }

    fn disarm_readiness(&self, id: u64) -> bool {
        if self.is_events() {
            self.cg.events_wait.disarm(id);
        }
        true
    }
}

// ── Directory view ──────────────────────────────────────────────────

/// A directory view onto a cgroup: its control files plus child cgroups.
#[derive(Debug)]
pub struct CgroupDir {
    cg: Arc<Cgroup>,
}

impl CgroupDir {
    fn child(&self, name: &str) -> Option<Arc<Cgroup>> {
        self.cg.children.lock().get(name).cloned()
    }

    /// The part of `cgroup_mkdir` that puts the new cgroup into the tree.
    fn make_child(&self, name: &str) -> Result<Arc<Cgroup>, FsError> {
        // `cgroup_kn_set_ugid`: `current_fsuid()` and `current_fsgid()`.
        let creator = Mover::current().fsids();
        let mut children = self.cg.children.lock();
        // `cgroup_kn_lock_live`: this directory can outlive its cgroup, as
        // the root of a mount does.
        if !self.cg.is_online() {
            return Err(FsError::NoDevice);
        }
        if children.contains_key(name) {
            return Err(FsError::Busy);
        }
        let child = Cgroup::new_child(name.to_string(), self.cg.clone(), creator);
        children.insert(ArenaString::copy_from_str(name), child.clone());
        Ok(child)
    }

    /// Active controller file on this cgroup as `(controller, file)`.
    fn ctrl_file(&self, name: &str) -> Option<(&'static str, &'static str)> {
        let states = snapshot_ctrl_states(&self.cg);
        for (cname, state) in &states {
            if let Some(f) = state
                .files()
                .iter()
                .copied()
                .find(|f| *f == name && controller_file_visible(&self.cg, f))
            {
                return Some((*cname, f));
            }
        }
        None
    }
}

/// Linux controller cftypes can be root-only, non-root-only, or present at
/// every level. `ControllerState::files()` describes the controller's stable
/// superset, while this kernfs-shaped filter selects the files visible at the
/// current hierarchy level.
fn controller_file_visible(cg: &Cgroup, file: &str) -> bool {
    if cg.is_root() {
        return matches!(
            file,
            // Base/statistical files which Linux publishes on the root.
            "cpu.stat"
                | "memory.stat"
                | "memory.numa_stat"
                | "memory.reclaim"
                | "memory.zswap.writeback"
                | "io.stat"
                | "cpuset.cpus.effective"
                | "cpuset.mems.effective"
                | "cpuset.cpus.subpartitions"
                | "cpuset.cpus.isolated"
                | "misc.current"
                | "misc.peak"
                | "misc.capacity"
        );
    }

    // These two cpuset diagnostics are root-only in Linux. Every other file
    // in a state belongs to a non-root cgroup.
    !matches!(
        file,
        "cpuset.cpus.subpartitions" | "cpuset.cpus.isolated" | "misc.capacity"
    )
}

/// Reject cgroup directory names that would break the tree or collide
/// with a control-file name.
fn valid_cgroup_name(name: &str) -> bool {
    !name.is_empty()
        && name != "."
        && name != ".."
        && !name.contains('/')
        && CoreFile::from_name(name).is_none()
        && !name.starts_with("cgroup.")
}

/// `cgroup_get_from_file`: the cgroup whose directory `dir` is, `None` for a
/// directory of another filesystem.
pub fn cgroup_of_dir(dir: &dyn DirOps) -> Option<Arc<Cgroup>> {
    let dir = dir.as_any()?.downcast_ref::<CgroupDir>()?;
    Some(dir.cg.clone())
}

impl DirOps for CgroupDir {
    fn as_any(&self) -> Option<&dyn core::any::Any> {
        Some(self)
    }

    // Directory ownership. The DirOps default silently DISCARDS the chown
    // (`set_dir_owners` is an empty body returning Ok), so a delegated
    // subtree reported root-owned however many times it was chowned.
    fn dir_owners(&self) -> (u32, u32) {
        *self.cg.owner.lock()
    }

    fn set_dir_owners(&self, uid: u32, gid: u32) {
        *self.cg.owner.lock() = (uid, gid);
    }

    // Directory chmod. `cg_set_access()` adjusts the delegated cgroup
    // DIRECTORY with the same `fchmod_and_chown()` helper it uses on the
    // attribute files, so the directory needs a real mode too — the
    // `dir_mode` default is a fixed constant and `set_dir_mode_async`
    // would otherwise discard the change.
    fn dir_mode(&self) -> u16 {
        *self.cg.mode.lock()
    }

    fn set_dir_mode_async<'a>(&'a self, perms: u16) -> FsFuture<'a, ()> {
        *self.cg.mode.lock() = perms & 0o7777;
        Box::pin(async { Ok(()) })
    }

    // systemd keeps what it knows of a unit here (`trusted.invocation_id`,
    // `user.delegate`).
    fn set_xattr<'a>(&'a self, name: &'a str, value: &'a [u8], flags: u32) -> FsFuture<'a, ()> {
        let set = self.cg.set_xattr(self.cg.ino, name, value, flags);
        Box::pin(async move { set })
    }

    fn get_xattr<'a>(&'a self, name: &'a str) -> FsFuture<'a, Vec<u8>> {
        let value = self.cg.xattr(self.cg.ino, name);
        Box::pin(async move { value })
    }

    fn list_xattr<'a>(&'a self) -> FsFuture<'a, Vec<u8>> {
        let names = self.cg.xattr_names(self.cg.ino);
        Box::pin(async move { Ok(names) })
    }

    fn remove_xattr<'a>(&'a self, name: &'a str) -> FsFuture<'a, ()> {
        let removed = self.cg.remove_xattr(self.cg.ino, name);
        Box::pin(async move { removed })
    }

    fn ino(&self) -> u64 {
        self.cg.ino
    }

    fn inode_attrs(&self) -> crate::InodeAttrs {
        crate::InodeAttrs {
            dev: cgroup_dev(),
            ..Default::default()
        }
    }

    fn lookup(&self, name: &str) -> Option<TcbArc<dyn FileOps>> {
        if let Some(f) = CoreFile::from_name(name) {
            if core_files_for(&self.cg).contains(&f) && core_file_shown(f) {
                return Some(CgroupAttrFile::open(self.cg.clone(), FileKind::Core(f)));
            }
            return None;
        }
        // PSI pressure files are present in every cgroup — root
        // included (Linux mirrors /proc/pressure there) — independent
        // of subtree_control.
        #[cfg(feature = "cgroup-psi")]
        if let Some(f) = psi::pressure_file(name, &self.cg) {
            return Some(f);
        }
        if let Some((ctrl, file)) = self.ctrl_file(name) {
            return Some(CgroupAttrFile::open(
                self.cg.clone(),
                FileKind::Ctrl(ctrl, file),
            ));
        }
        // Base cpu.stat: present everywhere the cpu controller isn't
        // (when it is, `ctrl_file` above already matched its richer
        // rendering).
        if name == "cpu.stat" {
            return Some(CgroupAttrFile::open(self.cg.clone(), FileKind::CpuStatBase));
        }
        None
    }

    fn lookup_dir(&self, name: &str) -> Option<TcbArc<dyn DirOps>> {
        let child = self.child(name)?;
        Some(TcbArc::new(CgroupDir { cg: child }))
    }

    fn iter<'a>(&'a self) -> Box<dyn Iterator<Item = DirEntry> + 'a> {
        // Names live in non-static storage; `enumerate` is the real
        // readdir surface (see DirOps docs).
        Box::new(core::iter::empty())
    }

    fn enumerate(&self, cursor: usize, max: usize) -> Vec<(String, FileType)> {
        let mut out: Vec<(String, FileType)> = Vec::new();
        for f in core_files_for(&self.cg) {
            if core_file_shown(*f) {
                out.push((f.file_name().to_string(), FileType::File));
            }
        }
        let states = snapshot_ctrl_states(&self.cg);
        for (_, state) in &states {
            for f in state.files() {
                if controller_file_visible(&self.cg, f) {
                    out.push((f.to_string(), FileType::File));
                }
            }
        }
        // Base cpu.stat when the cpu controller isn't active here.
        if !states.iter().any(|(name, _)| *name == "cpu") {
            out.push(("cpu.stat".to_string(), FileType::File));
        }
        #[cfg(feature = "cgroup-psi")]
        if psi::files_visible(&self.cg) {
            for f in psi::file_names() {
                out.push((f.to_string(), FileType::File));
            }
        }
        let children = crate::tcb_map::list_locked(
            &self.cg.children,
            |children| children.len(),
            |children, names| names.extend(children.keys().map(|n| String::from(n.as_str()))),
        );
        for name in children.unwrap_or_default() {
            out.push((name, FileType::Dir));
        }
        out.into_iter().skip(cursor).take(max).collect()
    }

    fn enumerate_async<'a>(
        &'a self,
        cursor: usize,
        max: usize,
    ) -> FsFuture<'a, Vec<(String, FileType)>> {
        let entries = self.enumerate(cursor, max);
        Box::pin(async move { Ok(entries) })
    }

    /// `kernfs_fop_readdir`: positions are name hashes, so a child cgroup
    /// removed while its parent is listed (`rmdir` of each name a systemd
    /// or `cgroup-tools` walk returns) moves no other name.
    fn readdir_async<'a>(&'a self, pos: u64, max: usize) -> FsFuture<'a, Vec<crate::ReaddirEntry>> {
        let entries = crate::readdir_by_name_hash(self.enumerate(0, usize::MAX), pos, max);
        Box::pin(async move { Ok(entries) })
    }

    fn mkdir<'a>(&'a self, name: &'a str) -> FsFuture<'a, TcbArc<dyn DirOps>> {
        Box::pin(async move {
            if !valid_cgroup_name(name) {
                return Err(FsError::InvalidPath);
            }
            // kernfs semantics: a directory can't shadow an existing
            // interface file (base cpu.stat, psi, controller files).
            if self.lookup(name).is_some() {
                return Err(FsError::Busy);
            }
            let _one_at_a_time = CGROUP_MUTEX.lock().await;
            // Enforce cgroup.max.depth / cgroup.max.descendants up the
            // ancestor chain.
            check_limits_for_new_child(&self.cg)?;
            let child = self.make_child(name)?;
            self.cg.count_descendant(&child, true);
            if let Some(hooks) = PERF_HOOKS.get() {
                (hooks.css_online)(&child);
            }
            Ok(TcbArc::new(CgroupDir { cg: child }) as TcbArc<dyn DirOps>)
        })
    }

    fn rmdir<'a>(&'a self, name: &'a str) -> FsFuture<'a, ()> {
        Box::pin(async move {
            let _one_at_a_time = CGROUP_MUTEX.lock().await;
            let child = self.child(name).ok_or(FsError::NotFound)?;
            // v2: removable only when it has no child cgroups and no
            // member processes/threads. From here on it gets none either.
            {
                let children = child.children.lock();
                let members = child.members.lock();
                let threads = child.threads.lock();
                if !children.is_empty() || !members.is_empty() || !threads.is_empty() {
                    return Err(FsError::Busy);
                }
                if child.dead.swap(true, Ordering::AcqRel) {
                    // Another rmdir is about to unlink it.
                    return Err(FsError::NotFound);
                }
            }
            self.cg.children.lock().remove(name);
            self.cg.count_descendant(&child, false);
            child.destroy();
            Ok(())
        })
    }
}

/// Reject `mkdir` that would exceed an ancestor's `cgroup.max.depth` or
/// `cgroup.max.descendants` (`cgroup_check_hierarchy_limits`): `EAGAIN`.
fn check_limits_for_new_child(parent: &Arc<Cgroup>) -> Result<(), FsError> {
    let new_depth = parent.depth + 1;
    let mut cur = Some(parent.clone());
    while let Some(c) = cur {
        if let Some(maxd) = *c.max_depth.lock() {
            if new_depth - c.depth > maxd {
                return Err(FsError::TryAgain);
            }
        }
        let maxn = *c.max_descendants.lock();
        if let Some(maxn) = maxn {
            if c.nr_descendants() + 1 > maxn {
                return Err(FsError::TryAgain);
            }
        }
        cur = c.parent.clone();
    }
    Ok(())
}

// ── FsInstance ──────────────────────────────────────────────────────

/// The cgroup-v2 filesystem. Mount at `/sys/fs/cgroup`.
#[derive(Debug)]
pub struct CgroupFs {
    /// What is at the root of a mount made in a cgroup namespace; `None` for
    /// the hierarchy's own root.
    top: Option<Arc<Cgroup>>,
}

impl CgroupFs {
    /// The whole hierarchy.
    pub fn new() -> Self {
        CgroupFs { top: None }
    }

    /// `cgroup_do_get_tree`: what a mount that the current task makes shows,
    /// the hierarchy from the root of its cgroup namespace down.
    pub fn for_mounter() -> Self {
        caller_pid().map_or_else(Self::new, |pid| {
            Self::in_namespace(&cgroup_namespace_of(pid))
        })
    }

    pub(crate) fn in_namespace(ns: &CgroupNamespace) -> Self {
        if ns.root.is_root() {
            return Self::new();
        }
        CgroupFs {
            top: Some(ns.root.clone()),
        }
    }
}

impl Default for CgroupFs {
    fn default() -> Self {
        CgroupFs::new()
    }
}

/// The cgroup2 superblock's `st_dev`. cgroup2 is one kernfs hierarchy
/// (`cgrp_dfl_root`) and every mount of it — including a cgroup
/// namespace's — shares the one superblock (`kernfs_get_tree` finds it
/// with `sget_fc`), so they all report one device.
pub fn cgroup_dev() -> u64 {
    static DEV: crate::inode_id::LazyAnonDev = crate::inode_id::LazyAnonDev::new();
    DEV.get()
}

impl crate::FsInstance for CgroupFs {
    fn root(&self) -> TcbArc<dyn DirOps> {
        let cg = self.top.clone().unwrap_or_else(root);
        TcbArc::new(CgroupDir { cg })
    }

    fn name(&self) -> &str {
        "cgroup2"
    }
    fn inode_identity(&self) -> usize {
        crate::shared_inodes::CGROUP2
    }

    fn show_options(&self) -> String {
        root_flags::show_options()
    }

    /// `cgroup_reconfigure`: a remount sets the hierarchy's flags.
    fn reconfigure(&self, options: &str) -> Result<(), FsError> {
        root_flags::apply(root_flags::parse(options)?);
        Ok(())
    }
}
