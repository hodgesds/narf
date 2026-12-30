// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! `cpuset` controller — pin a cgroup to a set of CPUs / memory nodes.
//!
//! Stores `cpuset.cpus` / `cpuset.mems` (requested) and computes
//! `cpuset.cpus.effective` / `cpuset.mems.effective` as
//! `parent.effective ∩ requested` (root effective = all online CPUs,
//! resolved from the live online set when read).
//! Applies the effective CPU set as the cpuset mask of member tasks
//! via the `narf-scheduler` cgroup affinity hook. The scheduler keeps
//! that mask separate from each task's user affinity mask and
//! dispatches on their intersection, so a cpuset move never destroys
//! a `sched_setaffinity(2)` request and detaching restores it.
//!
//! ## REAL vs best-effort
//!
//! - **`cpuset.cpus.effective`**: REAL — the effective mask is pushed
//!   to member tasks as their cpuset mask via
//!   `narf_scheduler::cgroup_set_affinity`, and the executor honours
//!   the composed effective affinity as a hard dispatch constraint
//!   (see `scheduler/src/cgroup.rs`). An empty effective set
//!   (requested disjoint from the parent) reads back empty, as on
//!   Linux, but member tasks fall back to the nearest non-empty
//!   ancestor effective set — never to every CPU.
//! - **Live re-propagation to descendant cgroups**: REAL. Each state
//!   keeps its parent state and a weak registry of its children, so
//!   effective masks are computed from the live ancestor chain and a
//!   write at any level re-pushes every subtree member's deepest
//!   effective set. Attach/detach likewise push the deepest level
//!   containing the task, so the core's leaf-to-root attach chain
//!   cannot widen a task back to an ancestor's set, and detach
//!   restores the user mask only once no level contains the task.
//! - **`cpuset.cpus.partition`**: REAL — a partition root claims its
//!   `cpuset.cpus.exclusive` (or, when that is empty, its `cpuset.cpus`)
//!   out of what its parent has not handed to other partitions, and
//!   those CPUs leave the parent's and its siblings' effective sets, so
//!   no task outside the partition is placed there (Linux
//!   `subpartitions_cpus`). The parent must be the hierarchy root or a
//!   partition root, and keeps at least one CPU when it is the root or
//!   has tasks of its own. Removing the partition, or making it a
//!   member, hands the CPUs back. The hierarchy root is always a
//!   partition root.
//! - **`isolated` partitions**: REAL — their CPUs, listed in the root's
//!   `cpuset.cpus.isolated`, are published to
//!   `narf_scheduler::isolation`, which leaves them out of idle stealing,
//!   idle-pull kicks, active balance, realtime pull, and wake and fork
//!   placement, as Linux's null scheduling domain does.
//! - **`cpuset.cpus.exclusive` / `.exclusive.effective`**: REAL — exclusive
//!   CPUs must sit in the parent's pool (online CPUs under the root, what a
//!   partition root holds, or a member parent's own exclusive CPUs), may not
//!   overlap a sibling's, and become the claim of a partition root.
//! - Where Linux keeps an invalid partition and reports `root invalid
//!   (...)`, a write that would make one is refused instead.
//! - **`cpuset.mems` / `.effective`**: REAL — the effective mask is
//!   worked out from the live ancestor chain and published as a hard per-task
//!   constraint through `narf-scheduler`.
//!   The fault-time mempolicy resolver intersects placement policy
//!   with this mask before asking the buddy allocator.
//! - Linux's legacy-v1 `cpuset.memory_migrate` is deliberately absent from
//!   this cgroup-v2 surface.
//!
//! Linux ref: `kernel/cgroup/cpuset.c`,
//! `Documentation/admin-guide/cgroup-v2.rst` §"Cpuset".

use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::any::Any;
use narf_lib::tcb_arena::{TcbArc, TcbWeak};

use narf_lib::cpumask::CpuMask;
use narf_lib::percpu::MAX_CPUS;
use narf_lib::sync::{lock_with_spare, IrqSafeSpinLock};

use super::controller::{Controller, ControllerState};
use super::CssRef;
use crate::FsError;

const FILES: &[&str] = &[
    "cpuset.cpus",
    "cpuset.cpus.effective",
    "cpuset.mems",
    "cpuset.mems.effective",
    "cpuset.cpus.partition",
    "cpuset.cpus.exclusive",
    "cpuset.cpus.exclusive.effective",
    "cpuset.cpus.isolated",
];

/// Width of the memory-node mask (`cpuset.mems`). CPU lists are
/// [`CpuMask`]s, bounded by [`MAX_CPUS`].
const MASK_BITS: u32 = 64;

/// Ensure the scheduler-side affinity hook is installed exactly once.
#[cfg(feature = "cgroup")]
fn ensure_hooks() {
    use core::sync::atomic::{AtomicBool, Ordering};
    static INSTALLED: AtomicBool = AtomicBool::new(false);
    if INSTALLED
        .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
        .is_ok()
    {
        narf_scheduler::install_cgroup_affinity_hook(narf_scheduler::apply_affinity);
    }
}

#[cfg(not(feature = "cgroup"))]
fn ensure_hooks() {}

/// Bitmask of all online CPUs (root cgroup's effective set).
///
/// The real online set (`online_cpu_set`, from AP bring-up), not the
/// scheduler's hot-plug counter (`online_count`): boot never calls
/// `cpu_bring_up`, so that counter stays at CPU 0 and a root sized from
/// it pinned every cgroup member to CPU 0.
#[cfg(feature = "cgroup")]
fn all_online_mask() -> CpuMask {
    narf_scheduler::online_cpu_set().mask()
}

#[cfg(not(feature = "cgroup"))]
fn all_online_mask() -> CpuMask {
    // Default to a single CPU when the scheduler seam is absent.
    CpuMask::single(0)
}

/// Parse a `cpuset.cpus` list (Linux `cpulist_parse`, strides included).
/// An empty string is the empty set ("inherit parent").
fn parse_cpus(s: &str) -> Result<CpuMask, FsError> {
    CpuMask::parse_list(s, MAX_CPUS).map_err(|_| FsError::InvalidData)
}

/// Linux `%*pbl` of a CPU set; the empty set renders empty.
fn format_cpus(mask: &CpuMask) -> String {
    alloc::format!("{}", mask.list())
}

/// Memory nodes that have RAM (Linux `node_states[N_MEMORY]`, which the
/// root cpuset's `cpuset.mems.effective` reports): every node with an online
/// memory block. Whether the node has free memory right now does not matter —
/// a node whose RAM is all in use, or all taken by the kernel image, is still
/// a memory node, and a task may be bound to it.
fn all_memory_mask() -> u64 {
    let mut mask = 0u64;
    for block in narf_memory::memory_blocks() {
        if block.online && block.node < 64 {
            mask |= 1u64 << block.node;
        }
    }
    if mask == 0 {
        // No block registry (no boot RAM recorded): fall back to the nodes
        // the allocator manages pages on.
        for node in 0..narf_memory::FRAME_MAX_NUMA_NODES {
            if narf_memory::node_total(node) != 0 {
                mask |= 1u64 << node;
            }
        }
    }
    if mask == 0 {
        1
    } else {
        mask
    }
}

/// Parse a node list ("0-3,5,7-9") into a node bitmask. An empty
/// string parses to `0` (meaning "inherit parent" at the policy
/// layer). Out-of-range or malformed input is rejected with
/// `InvalidData`.
fn parse_nodelist(s: &str) -> Result<u64, FsError> {
    let s = s.trim();
    if s.is_empty() {
        return Ok(0);
    }
    let mut mask: u64 = 0;
    for part in s.split(',') {
        let part = part.trim();
        if part.is_empty() {
            return Err(FsError::InvalidData);
        }
        if let Some((lo, hi)) = part.split_once('-') {
            let lo: u32 = lo.trim().parse().map_err(|_| FsError::InvalidData)?;
            let hi: u32 = hi.trim().parse().map_err(|_| FsError::InvalidData)?;
            if lo > hi || hi >= MASK_BITS {
                return Err(FsError::InvalidData);
            }
            for c in lo..=hi {
                mask |= 1u64 << c;
            }
        } else {
            let c: u32 = part.parse().map_err(|_| FsError::InvalidData)?;
            if c >= MASK_BITS {
                return Err(FsError::InvalidData);
            }
            mask |= 1u64 << c;
        }
    }
    Ok(mask)
}

/// Render a node bitmask back to list syntax ("0-3,5"). Empty mask
/// renders to the empty string.
fn format_nodelist(mut mask: u64) -> String {
    let mut out = String::new();
    let mut bit: u32 = 0;
    let mut first = true;
    while mask != 0 {
        // Advance to the next set bit.
        let tz = mask.trailing_zeros();
        bit += tz;
        mask >>= tz;
        // Find the run length.
        let run = mask.trailing_ones();
        let lo = bit;
        let hi = bit + run - 1;
        if !first {
            out.push(',');
        }
        first = false;
        if lo == hi {
            out.push_str(&alloc::format!("{lo}"));
        } else {
            out.push_str(&alloc::format!("{lo}-{hi}"));
        }
        bit += run;
        mask >>= run;
    }
    out
}

#[derive(Debug)]
pub struct CpuSetController;

impl Controller for CpuSetController {
    fn name(&self) -> &'static str {
        "cpuset"
    }

    fn new_state(
        &self,
        parent: Option<TcbArc<dyn ControllerState>>,
    ) -> TcbArc<dyn ControllerState> {
        ensure_hooks();
        // Inheritance: the effective mask we may grant is bounded by
        // the parent's effective mask; the root's effective mask is
        // every online CPU. The parent state itself is retained so
        // effective masks track later ancestor writes, and this state
        // registers weakly with the parent so ancestor writes can
        // re-propagate into this subtree.
        let is_root = parent.is_none();
        let parent = parent
            .as_ref()
            .and_then(|p| p.as_any().downcast_ref::<CpuSetState>())
            .and_then(|p| p.me.upgrade());
        let state = TcbArc::new_cyclic(|me: &TcbWeak<CpuSetState>| CpuSetState {
            css: CssRef::new(),
            is_root,
            me: me.clone(),
            parent,
            children: IrqSafeSpinLock::new(narf_lib::tcb_arena::TcbVec::new()),
            cpus: IrqSafeSpinLock::new(crate::tcb_map::ArenaString::new()),
            exclusive: IrqSafeSpinLock::new(crate::tcb_map::ArenaString::new()),
            mems: IrqSafeSpinLock::new(crate::tcb_map::ArenaString::new()),
            // The hierarchy root is always a partition root (Linux);
            // every other level starts as a plain member.
            partition: IrqSafeSpinLock::new(crate::tcb_map::ArenaString::copy_from_str(
                if is_root { "root" } else { "member" },
            )),
            members: IrqSafeSpinLock::new(crate::tcb_map::TcbSet::new()),
            live: core::sync::atomic::AtomicBool::new(false),
        });
        if let Some(parent_state) = state.parent_state() {
            let mut children = lock_with_spare(|| parent_state.children.lock(), 1);
            children.retain(|child| child.strong_count() > 0);
            children.push(TcbArc::downgrade(&state));
        }
        state
    }
}

#[derive(Debug)]
pub struct CpuSetState {
    css: CssRef,
    /// The hierarchy root: its parent set is "every online CPU", resolved
    /// when read (Linux's top_cpuset tracks hot-plug), so a root created
    /// before the APs came up does not stay narrowed to the boot CPU.
    is_root: bool,
    /// This state, for a child that is made to refer to it.
    me: TcbWeak<CpuSetState>,
    /// Parent cgroup's cpuset state, retained so effective masks are
    /// computed from the live ancestor chain instead of a creation-time
    /// snapshot. `None` at the root (or when this is the topmost level
    /// with the controller active).
    parent: Option<TcbArc<CpuSetState>>,
    /// Child cpuset states, weakly held: a write here re-propagates
    /// into every live descendant. Dead entries are pruned on use.
    children: IrqSafeSpinLock<narf_lib::tcb_arena::TcbVec<TcbWeak<CpuSetState>>>,
    /// Requested cpu list, e.g. "0-3" (empty = inherit parent).
    cpus: IrqSafeSpinLock<crate::tcb_map::ArenaString>,
    /// `cpuset.cpus.exclusive`: CPUs this level reserves for itself among
    /// its siblings, and claims when it becomes a partition root (empty =
    /// claim `cpuset.cpus`).
    exclusive: IrqSafeSpinLock<crate::tcb_map::ArenaString>,
    mems: IrqSafeSpinLock<crate::tcb_map::ArenaString>,
    partition: IrqSafeSpinLock<crate::tcb_map::ArenaString>,
    /// Pids attached at this cgroup level. The core attaches a task
    /// at every ancestor level, so this is the subtree's membership
    /// as seen from here.
    members: IrqSafeSpinLock<crate::tcb_map::TcbSet<u64>>,
    /// The live hierarchy's root (set by cgroupfs): only its isolated
    /// partitions are published to the scheduler, so a detached tree (a
    /// test's) never changes what the scheduler balances.
    live: core::sync::atomic::AtomicBool,
}

/// What one level of the tree has. Each level's is worked out from the one
/// above it, see [`CpuSetState::share_in`].
struct Share {
    /// The CPUs it holds before handing any to child partitions.
    base: CpuMask,
    /// `cpuset.cpus.effective`: what it holds less what its child partitions
    /// took. May be empty when the request is disjoint from the parent.
    effective: CpuMask,
    /// `effective` of the nearest level, from this one up, that has any.
    /// Empty never widens to every CPU.
    nearest: CpuMask,
    /// The mask to push to member tasks, see [`CpuSetState::binding_mask`].
    binding: CpuMask,
}

impl CpuSetState {
    fn parent_state(&self) -> Option<&CpuSetState> {
        self.parent.as_deref()
    }

    fn requested_cpus(&self) -> CpuMask {
        parse_cpus(&self.cpus.lock()).unwrap_or(CpuMask::EMPTY)
    }

    fn requested_exclusive(&self) -> CpuMask {
        parse_cpus(&self.exclusive.lock()).unwrap_or(CpuMask::EMPTY)
    }

    /// What a partition root claims from its parent: `cpuset.cpus.exclusive`
    /// when set, else `cpuset.cpus` (Linux `effective_xcpus`).
    fn claim_of(cpus: CpuMask, exclusive: CpuMask) -> CpuMask {
        if exclusive.is_empty() {
            cpus
        } else {
            exclusive
        }
    }

    fn claim(&self) -> CpuMask {
        Self::claim_of(self.requested_cpus(), self.requested_exclusive())
    }

    /// A partition root below the hierarchy root.
    fn is_partition_child(&self) -> bool {
        !self.is_root && self.is_partition_root()
    }

    /// What this level has, below a level that has `above` (`None`: it is the
    /// topmost).
    ///
    /// A partition root holds its claim, taken from its parent's holding; any
    /// other level holds `parent.effective ∩ requested`, or the parent's
    /// effective set when the request is empty ("inherit"). The parent of the
    /// hierarchy root is every online CPU.
    fn share_in(&self, above: Option<&Share>) -> Share {
        let requested = self.requested_cpus();
        let partition = self.is_partition_child();
        let base = if partition {
            let pool = above.map_or_else(all_online_mask, |a| a.base);
            self.claim() & pool
        } else {
            let pool = match above {
                Some(above) => above.effective,
                None => all_online_mask(),
            };
            if requested.is_empty() {
                pool
            } else {
                requested & pool
            }
        };
        // The CPUs handed to child partition roots, which no other task of
        // this level or its other children may use (`subpartitions_cpus`).
        let granted = self
            .children_states()
            .iter()
            .filter(|child| child.is_partition_root())
            .fold(CpuMask::EMPTY, |acc, child| acc | (child.claim() & base));
        let effective = base.and_not(&granted);
        let nearest = if effective.is_empty() {
            above.map_or(CpuMask::EMPTY, |a| a.nearest)
        } else {
            effective
        };
        let inherits = requested.is_empty() && !partition;
        let binding = match above {
            Some(above) if inherits => above.binding,
            // Unconstrained but for the CPUs child partitions took.
            None if inherits && self.is_root => CpuMask::FULL.and_not(&granted),
            _ => nearest,
        };
        Share {
            base,
            effective,
            nearest,
            binding,
        }
    }

    /// What this level has, worked out from the live ancestor chain. That is
    /// as long as userspace made it, so no call per level.
    fn share(&self) -> Share {
        let mut ancestors = Vec::new();
        let mut level = self.parent_state();
        while let Some(state) = level {
            ancestors.push(state);
            level = state.parent_state();
        }
        let mut above: Option<Share> = None;
        while let Some(state) = ancestors.pop() {
            above = Some(state.share_in(above.as_ref()));
        }
        self.share_in(above.as_ref())
    }

    /// The CPUs this level holds before handing any to child partitions.
    fn base_cpus(&self) -> CpuMask {
        self.share().base
    }

    /// This level's effective CPUs.
    fn current_effective_cpus(&self) -> CpuMask {
        self.share().effective
    }

    /// The mask to push to member tasks. An inheriting level binds
    /// exactly as its parent does — at the root that is no constraint
    /// at all (`FULL`, so CPUs hot-plugged later are not excluded by
    /// a stale online snapshot); any other level binds its effective
    /// set with the empty-set ancestor fallback.
    fn binding_mask(&self) -> CpuMask {
        self.share().binding
    }

    fn children_states(&self) -> Vec<TcbArc<CpuSetState>> {
        self.children
            .lock()
            .retain(|child| child.strong_count() > 0);
        narf_lib::sync::snapshot_pre_reserved(
            || self.children.lock(),
            |children| children.len(),
            |children, live| live.extend(children.iter().filter_map(TcbWeak::upgrade)),
        )
    }

    /// Every level below this one, each before those below it. No lock is held
    /// between two steps.
    fn descendants(&self) -> impl Iterator<Item = TcbArc<CpuSetState>> {
        let mut stack = self.children_states();
        core::iter::from_fn(move || {
            let state = stack.pop()?;
            stack.extend(state.children_states());
            Some(state)
        })
    }

    /// Call `visit` with this level and each one below it, in the order of
    /// [`Self::descendants`], and with what it has.
    fn for_each_share(&self, mut visit: impl FnMut(&CpuSetState, &Share)) {
        let share = Arc::new(self.share());
        visit(self, &share);
        let below = |state: &CpuSetState, share: &Arc<Share>| -> Vec<_> {
            let children = state.children_states().into_iter();
            children.map(|child| (child, share.clone())).collect()
        };
        let mut stack = below(self, &share);
        while let Some((state, above)) = stack.pop() {
            let share = Arc::new(state.share_in(Some(&above)));
            visit(&state, &share);
            stack.extend(below(&state, &share));
        }
    }

    /// Whether a level right below this one has `pid`. The core attaches and
    /// detaches leaf-to-root, so that one, or one below it, binds the task.
    fn child_holds(&self, pid: u64) -> bool {
        let children = self.children_states();
        children
            .iter()
            .any(|child| child.members.lock().contains(&pid))
    }

    /// Re-apply the binding constraint to every member of this
    /// subtree. Called after a `cpuset.cpus` write here: descendants'
    /// effective sets are recomputed from the live chain, so a
    /// narrowing (or widening) at this level reaches tasks placed in
    /// child cgroups earlier, each under its own deepest set.
    fn recompute_and_apply_cpus(&self) {
        let mut masks = alloc::collections::BTreeMap::new();
        self.for_each_share(|state, share| {
            for &pid in state.members.lock().iter() {
                masks.insert(pid, share.binding);
            }
        });
        for (pid, mask) in masks {
            push_affinity(pid, mask);
        }
    }

    fn partition_kind(&self) -> String {
        String::from(self.partition.lock().as_str())
    }

    fn is_partition_root(&self) -> bool {
        matches!(self.partition_kind().as_str(), "root" | "isolated")
    }

    /// Whether a sibling reserves any of `mask`: its `cpuset.cpus.exclusive`,
    /// or the claim of a sibling partition root.
    fn sibling_exclusive_overlap(&self, mask: CpuMask) -> bool {
        let Some(parent) = self.parent_state() else {
            return false;
        };
        parent.children_states().iter().any(|sibling| {
            !core::ptr::eq(&**sibling, self)
                && (sibling.requested_exclusive().intersects(&mask)
                    || (sibling.is_partition_root() && sibling.base_cpus().intersects(&mask)))
        })
    }

    /// Whether this level has tasks of its own, not only in children.
    fn has_direct_tasks(&self) -> bool {
        let children = self.children_states();
        self.members.lock().iter().any(|pid| {
            !children
                .iter()
                .any(|child| child.members.lock_nested(1).contains(pid))
        })
    }

    fn child_partitions(&self) -> bool {
        self.children_states()
            .iter()
            .any(|child| child.is_partition_root())
    }

    /// Validate this level as a partition root claiming `claim`. The
    /// parent must be the hierarchy root or a partition root; the claim
    /// must be non-empty, come out of what the parent has not handed to
    /// other partitions, and miss every sibling's exclusive CPUs; the
    /// parent must keep a CPU when it is the root or has tasks of its own
    /// (Linux refuses to empty such a parent); and any child partition
    /// must still fit inside.
    fn validate_claim(&self, claim: CpuMask) -> Result<(), FsError> {
        let available = match self.parent_state() {
            Some(parent) => {
                if !parent.is_root && !parent.is_partition_root() {
                    return Err(FsError::InvalidData);
                }
                let mine = if self.is_partition_root() {
                    self.base_cpus()
                } else {
                    CpuMask::EMPTY
                };
                let available = parent.current_effective_cpus() | mine;
                let left = available.and_not(&claim) & all_online_mask();
                if (parent.is_root || parent.has_direct_tasks()) && left.is_empty() {
                    return Err(FsError::InvalidData);
                }
                available
            }
            None => all_online_mask(),
        };
        if claim.is_empty()
            || !claim.is_subset_of(&available)
            || self.sibling_exclusive_overlap(claim)
        {
            return Err(FsError::InvalidData);
        }
        if !self
            .descendants()
            .all(|below| !below.is_partition_root() || below.claim().is_subset_of(&claim))
        {
            return Err(FsError::InvalidData);
        }
        Ok(())
    }

    /// Validate a `cpuset.cpus.partition` write. The hierarchy root is
    /// always a partition root and cannot be demoted; a level with child
    /// partitions cannot stop being one (Linux would invalidate them).
    fn validate_partition(&self, text: &str) -> Result<(), FsError> {
        if self.is_root {
            return if text == "root" {
                Ok(())
            } else {
                Err(FsError::InvalidData)
            };
        }
        if text == "member" {
            return if self.child_partitions() {
                Err(FsError::Busy)
            } else {
                Ok(())
            };
        }
        self.validate_claim(self.claim())
    }

    /// Validate a `cpuset.cpus` write: a partition root claiming its
    /// `cpuset.cpus` must still hold a valid claim.
    fn validate_cpus_write(&self, requested: CpuMask) -> Result<(), FsError> {
        if !self.is_partition_child() {
            return Ok(());
        }
        self.validate_claim(Self::claim_of(requested, self.requested_exclusive()))
    }

    /// The CPUs a child's `cpuset.cpus.exclusive` may name: every online
    /// CPU under the root, what a partition root holds, or a member's own
    /// exclusive CPUs (Linux: the parent's `cpus.exclusive.effective`).
    fn exclusive_pool(&self) -> CpuMask {
        if self.is_root {
            all_online_mask()
        } else if self.is_partition_root() {
            self.base_cpus()
        } else {
            self.requested_exclusive()
        }
    }

    /// Validate a `cpuset.cpus.exclusive` write: inside the parent's pool,
    /// clear of every sibling's exclusive CPUs, still holding the children's
    /// exclusive CPUs, and a valid claim if this level is a partition root.
    fn validate_exclusive_write(&self, requested: CpuMask) -> Result<(), FsError> {
        if self.is_root {
            return Err(FsError::ReadOnly);
        }
        if !requested.is_empty() {
            let pool = match self.parent_state() {
                Some(parent) => parent.exclusive_pool(),
                None => all_online_mask(),
            };
            if !requested.is_subset_of(&pool)
                || self.sibling_exclusive_overlap(requested)
                || !self
                    .children_states()
                    .iter()
                    .all(|child| child.requested_exclusive().is_subset_of(&requested))
            {
                return Err(FsError::InvalidData);
            }
        }
        if self.is_partition_child() {
            self.validate_claim(Self::claim_of(self.requested_cpus(), requested))?;
        }
        Ok(())
    }

    /// `cpuset.cpus.exclusive.effective`: what a partition root holds, or
    /// a member's exclusive CPUs that its parent's pool still has.
    fn effective_exclusive(&self) -> CpuMask {
        if self.is_partition_child() {
            return self.base_cpus();
        }
        let pool = match self.parent_state() {
            Some(parent) => parent.exclusive_pool(),
            None => all_online_mask(),
        };
        self.requested_exclusive() & pool
    }

    /// The CPUs of every `isolated` partition in this subtree
    /// (`isolated_cpus`).
    fn isolated_cpus(&self) -> CpuMask {
        let mut mask = CpuMask::EMPTY;
        self.for_each_share(|state, share| {
            if !state.is_root && state.partition_kind() == "isolated" {
                mask |= share.base;
            }
        });
        mask
    }

    /// The hierarchy root of this tree.
    fn top(&self) -> &CpuSetState {
        let mut top = self;
        while let Some(parent) = top.parent_state() {
            top = parent;
        }
        top
    }

    /// Mark this state as the live hierarchy's root (cgroupfs calls it once
    /// it installs the root's cpuset).
    pub(crate) fn mark_hierarchy_root(&self) {
        self.live.store(true, core::sync::atomic::Ordering::Release);
    }

    /// After a write here: re-apply the set of every task it can change.
    /// A partition root's claim moves CPUs out of (or back into) its
    /// parent and siblings, so `moved` widens the re-apply to the parent's
    /// subtree; any other write changes only this subtree. Then publish the
    /// isolated CPUs to the scheduler when this is the live hierarchy.
    fn apply_change(&self, moved: bool) {
        let scope = match self.parent_state() {
            Some(parent) if moved => parent,
            _ => self,
        };
        scope.recompute_and_apply_cpus();
        let top = self.top();
        if top.live.load(core::sync::atomic::Ordering::Acquire) {
            narf_scheduler::isolation::set_isolated_cpus(&top.isolated_cpus());
        }
    }

    /// This level is going away: a partition root hands its CPUs back to its
    /// parent and siblings (and out of the isolated set).
    fn hand_back(&self) {
        if self.is_partition_child() {
            if let Some(parent) = self.parent_state() {
                parent.apply_change(false);
            }
        }
    }

    /// The memory nodes that this level holds its tasks to, below a level that
    /// holds them to `above`: what it asks for of what the parent has, or all of
    /// that if it asks for nothing the parent has (`update_nodemasks_hier`).
    /// `None` where nobody asked for any, so that a node which comes later is
    /// not left out.
    fn mems_in(&self, above: Option<u64>) -> Option<u64> {
        let own = parse_nodelist(&self.mems.lock()).unwrap_or(0);
        if own == 0 {
            return above;
        }
        let pool = above.unwrap_or_else(all_memory_mask);
        Some(match pool & own {
            0 => pool,
            both => both,
        })
    }

    /// [`Self::mems_in`], worked out from the live ancestor chain.
    fn mems(&self) -> Option<u64> {
        let mut levels = alloc::vec![self];
        while let Some(parent) = levels[levels.len() - 1].parent_state() {
            levels.push(parent);
        }
        levels
            .iter()
            .rev()
            .fold(None, |above, level| level.mems_in(above))
    }

    /// `cpuset.mems.effective`.
    fn current_effective_mems(&self) -> u64 {
        self.mems().unwrap_or_else(all_memory_mask)
    }

    /// The memory nodes to push to member tasks.
    fn binding_mems(&self) -> u64 {
        self.mems().unwrap_or(narf_scheduler::ALL_NUMA_NODES)
    }

    /// Hold every task of this subtree to the nodes of its own level
    /// (`cpuset_update_tasks_nodemask`), after a `cpuset.mems` write here.
    fn apply_mems(&self) {
        let mut masks = alloc::collections::BTreeMap::new();
        // A level comes before those below it, so the one a task is in decides.
        let mut visit = |state: &CpuSetState, mems: Option<u64>| -> Vec<_> {
            for &pid in state.members.lock().iter() {
                masks.insert(pid, mems);
            }
            let children = state.children_states().into_iter();
            children.map(|child| (child, mems)).collect()
        };
        let mut stack = visit(self, self.mems());
        while let Some((state, above)) = stack.pop() {
            let mems = state.mems_in(above);
            stack.extend(visit(&state, mems));
        }
        for (pid, mems) in masks {
            push_mems(pid, mems.unwrap_or(narf_scheduler::ALL_NUMA_NODES));
        }
    }
}

/// Boot trace (level 7, debug): the first few attaches record the CPU set pushed to the
/// task as its affinity, so a hardware boot shows cgroup placement no
/// longer narrows tasks to CPU 0. Recorded in the klog store for dmesg;
/// not printed to the console at default loglevel.
fn trace_attach(pid: u64, effective: CpuMask) {
    use core::sync::atomic::{AtomicU32, Ordering};
    static LOGGED: AtomicU32 = AtomicU32::new(0);
    if LOGGED.fetch_add(1, Ordering::Relaxed) < 8 {
        use core::fmt::Write as _;
        let _ = writeln!(
            narf_console::PriorityWriter::<7>,
            "  cgroup-cpuset: attach pid={pid} cpus={} (online {})",
            format_cpus(&effective),
            format_cpus(&all_online_mask()),
        );
    }
}

#[cfg(feature = "cgroup")]
fn push_affinity(pid: u64, mask: CpuMask) {
    let _ = narf_scheduler::cgroup_set_affinity(pid, &mask);
}

#[cfg(not(feature = "cgroup"))]
fn push_affinity(_pid: u64, _mask: CpuMask) {}

/// Drop the cpuset constraint, restoring the task's user mask.
#[cfg(feature = "cgroup")]
fn clear_affinity(pid: u64) {
    let _ = narf_scheduler::clear_affinity(pid);
}

#[cfg(not(feature = "cgroup"))]
fn clear_affinity(_pid: u64) {}

#[cfg(feature = "cgroup")]
fn push_mems(pid: u64, mask: u64) {
    let _ = narf_scheduler::set_cgroup_mems(pid, mask);
}

#[cfg(not(feature = "cgroup"))]
fn push_mems(_pid: u64, _mask: u64) {}

impl Drop for CpuSetState {
    #[inline(never)]
    fn drop(&mut self) {
        self.hand_back();
        super::drop_parents_tcb(self.parent.take(), |state| {
            state.hand_back();
            state.parent.take()
        });
    }
}

impl ControllerState for CpuSetState {
    fn files(&self) -> &'static [&'static str] {
        FILES
    }

    fn read(&self, file: &str) -> String {
        let line = |s: &str| {
            let mut o = String::from(s);
            o.push('\n');
            o
        };
        match file {
            "cpuset.cpus" => line(&self.cpus.lock()),
            "cpuset.cpus.effective" => line(&format_cpus(&self.current_effective_cpus())),
            "cpuset.mems" => line(&self.mems.lock()),
            "cpuset.mems.effective" => line(&format_nodelist(self.current_effective_mems())),
            "cpuset.cpus.partition" => line(&self.partition.lock()),
            "cpuset.cpus.exclusive" => line(&self.exclusive.lock()),
            "cpuset.cpus.exclusive.effective" => line(&format_cpus(&self.effective_exclusive())),
            "cpuset.cpus.isolated" => line(&format_cpus(&self.isolated_cpus())),
            _ => String::new(),
        }
    }

    fn write(&self, file: &str, buf: &[u8]) -> Result<(), FsError> {
        let text = core::str::from_utf8(buf)
            .map_err(|_| FsError::InvalidData)?
            .trim();
        match file {
            "cpuset.cpus" => {
                // Validate before storing so a malformed list — or a
                // partition violation — leaves state untouched.
                let requested = parse_cpus(text)?;
                self.validate_cpus_write(requested)?;
                *self.cpus.lock() = crate::tcb_map::ArenaString::copy_from_str(text);
                self.apply_change(self.is_partition_child());
                Ok(())
            }
            "cpuset.cpus.exclusive" => {
                let requested = parse_cpus(text)?;
                self.validate_exclusive_write(requested)?;
                *self.exclusive.lock() = crate::tcb_map::ArenaString::copy_from_str(text);
                if self.is_partition_child() {
                    self.apply_change(true);
                }
                Ok(())
            }
            "cpuset.mems" => {
                // Nodes that the parent does not have are kept and give
                // nothing now; ones that the machine does not have are refused
                // (`update_nodemask`).
                if parse_nodelist(text)? & !all_memory_mask() != 0 {
                    return Err(FsError::InvalidData);
                }
                *self.mems.lock() = crate::tcb_map::ArenaString::copy_from_str(text);
                self.apply_mems();
                Ok(())
            }
            "cpuset.cpus.partition" => {
                // v2 accepts "member" | "root" | "isolated", subject to
                // `validate_partition`. A partition root takes its CPUs
                // from its parent and siblings; an isolated one also
                // leaves them out of load balancing.
                if !matches!(text, "member" | "root" | "isolated") {
                    return Err(FsError::InvalidData);
                }
                self.validate_partition(text)?;
                let before = self.partition_kind();
                *self.partition.lock() = crate::tcb_map::ArenaString::copy_from_str(text);
                self.apply_change(true);
                // `notify_partition_change`.
                if before != text {
                    self.css.notify("cpuset.cpus.partition");
                }
                Ok(())
            }
            _ => Err(FsError::ReadOnly),
        }
    }

    fn writable(&self, file: &str) -> bool {
        matches!(
            file,
            "cpuset.cpus" | "cpuset.mems" | "cpuset.cpus.partition" | "cpuset.cpus.exclusive"
        )
    }

    fn on_attach(&self, pid: u64) {
        self.members.lock().insert(pid);
        // `cpuset_attach`: a task is bound to the cpuset it is in. The core
        // attaches leaf-to-root, so the levels above find it bound already.
        // The push lands in the scheduler's cpuset mask, leaving the user
        // mask intact for detach.
        if self.child_holds(pid) {
            return;
        }
        trace_attach(pid, self.current_effective_cpus());
        push_affinity(pid, self.binding_mask());
        push_mems(pid, self.binding_mems());
    }

    /// `cpuset_fork`. The masks are pushed until they are the ones of the
    /// moment, since a write to this level or one above may come in between.
    fn post_fork(&self, tid: u64) {
        let now = || (self.binding_mask(), self.binding_mems());
        let mut masks = now();
        loop {
            push_affinity(tid, masks.0);
            push_mems(tid, masks.1);
            let after = now();
            if after == masks {
                break;
            }
            masks = after;
        }
    }

    fn on_detach(&self, pid: u64) {
        self.members.lock().remove(&pid);
        // Restore in stages as the core detaches leaf-to-root: while a level
        // below still contains the task, its set binds; then that of the next
        // level above; once no level does, the user mask is effective again.
        if !self.child_holds(pid) {
            let mut ancestor = self.parent_state();
            let mut bound = false;
            while let Some(state) = ancestor {
                if state.members.lock().contains(&pid) {
                    push_affinity(pid, state.binding_mask());
                    push_mems(pid, state.binding_mems());
                    bound = true;
                    break;
                }
                ancestor = state.parent_state();
            }
            if !bound {
                clear_affinity(pid);
                push_mems(pid, narf_scheduler::ALL_NUMA_NODES);
            }
        }
    }

    fn css(&self) -> Option<&CssRef> {
        Some(&self.css)
    }

    fn as_any(&self) -> &dyn Any {
        self
    }
}

/// What a level gives to its tasks reaches each of them by its Linux id, the
/// threads of a process like its leader, and the scheduler keeps it by task.
/// The level a task is in decides, not one above it.
#[cfg(feature = "cgroup")]
fn smoke_cpuset_reaches_every_thread() -> narf_kernel_test::TestResult {
    use narf_kernel_test::TestResult;
    use narf_scheduler::{task_affinity, task_mems_allowed, CpuSet, TaskId, ALL_NUMA_NODES};

    /// A process and another thread of it, and their tasks: other numbers.
    const IDS: [u64; 2] = [3_300_000_711, 3_300_000_712];
    const TASKS: [u64; 2] = [0x4350_5553_4554, 0x4350_5553_4555];
    fn task_of(id: u64) -> Option<u64> {
        let at = IDS.iter().position(|known| *known == id)?;
        TASKS.get(at).copied()
    }
    fn attached() -> TestResult {
        let root = CpuSetController.new_state(None);
        let leaf = CpuSetController.new_state(Some(root.clone()));
        if leaf.files().contains(&"cpuset.memory_migrate")
            || leaf.write("cpuset.memory_migrate", b"1").is_ok()
        {
            return TestResult::Fail("legacy cpuset.memory_migrate leaked into cgroup2");
        }
        // Any memory node will do; node 0 need not be one.
        let node = all_memory_mask().trailing_zeros();
        let node_text = alloc::format!("{node}");
        let Some(cpu) = all_online_mask().last() else {
            return TestResult::Fail("no CPU is online");
        };
        let cpu_text = alloc::format!("{cpu}");
        for id in IDS {
            leaf.on_attach(id);
            root.on_attach(id);
        }
        // Nobody asked for anything: no constraint.
        if TASKS.map(task_mems_allowed) != [ALL_NUMA_NODES; 2] {
            return TestResult::Fail("a cpuset without cpuset.mems held its tasks to some nodes");
        }
        if leaf.write("cpuset.cpus", cpu_text.as_bytes()).is_err()
            || leaf.write("cpuset.mems", node_text.as_bytes()).is_err()
        {
            return TestResult::Fail("a CPU or a memory node of the machine was refused");
        }
        let one = Some(CpuSet::from_mask(CpuMask::single(cpu)));
        if TASKS.map(|task| task_affinity(TaskId(task))) != [one; 2] {
            return TestResult::Fail("cpuset.cpus did not reach every thread");
        }
        if TASKS.map(task_mems_allowed) != [1u64 << node; 2] {
            return TestResult::Fail("cpuset.mems did not reach every thread");
        }
        // They keep it when the levels above are attached after their own.
        for id in IDS {
            leaf.on_attach(id);
            root.on_attach(id);
        }
        if TASKS.map(task_mems_allowed) != [1u64 << node; 2] {
            return TestResult::Fail("a level above replaced the nodes of a task's own");
        }
        // A write above gives the tasks what their own level then has.
        if root.write("cpuset.mems", b"").is_err()
            || TASKS.map(task_mems_allowed) != [1u64 << node; 2]
        {
            return TestResult::Fail("a write above took the tasks out of their own cpuset");
        }
        for id in IDS {
            leaf.on_detach(id);
            root.on_detach(id);
        }
        if TASKS.map(task_mems_allowed) != [ALL_NUMA_NODES; 2]
            || TASKS
                .iter()
                .any(|task| task_affinity(TaskId(*task)).is_some())
        {
            return TestResult::Fail("detaching did not lift the constraints");
        }
        // A node that the machine does not have.
        let absent = (!all_memory_mask()).trailing_zeros();
        if absent < MASK_BITS
            && leaf
                .write("cpuset.mems", alloc::format!("{absent}").as_bytes())
                .is_ok()
        {
            return TestResult::Fail("a memory node that does not exist was accepted");
        }
        TestResult::Pass
    }
    // A scheduler test may have taken the hook out.
    narf_scheduler::install_cgroup_affinity_hook(narf_scheduler::apply_affinity);
    let result = narf_scheduler::cgroup::with_process_task_resolver_for_test(task_of, attached);
    for task in TASKS {
        narf_scheduler::clear_task_mems_allowed(task);
        let _ = narf_scheduler::clear_task_cpuset_mask(TaskId(task));
    }
    result
}
#[cfg(feature = "cgroup")]
narf_kernel_test::kernel_test_in!("filesystem/cgroupfs", smoke_cpuset_reaches_every_thread);

/// The root cpuset's effective CPUs are every online CPU — the APs
/// included — and a child that inherits ("" request) sees the same set.
/// The root used to size its mask from the scheduler's hot-plug counter,
/// which stays at CPU 0 because boot never calls `cpu_bring_up`; every
/// cgroup then inherited `{0}` and `on_attach` pinned each task systemd
/// placed (and, through the inheritable affinity, all of its
/// descendants) to CPU 0.
#[cfg(feature = "cgroup")]
fn smoke_cpuset_root_effective_is_every_online_cpu() -> narf_kernel_test::TestResult {
    use narf_kernel_test::TestResult;

    let online = narf_scheduler::online_cpu_set().mask();
    let want = {
        let mut s = format_cpus(&online);
        s.push('\n');
        s
    };
    let root = CpuSetController.new_state(None);
    if root.read("cpuset.cpus.effective") != want {
        return TestResult::Fail("root cpuset.cpus.effective is not the online CPU set");
    }
    let child = CpuSetController.new_state(Some(root.clone()));
    if child.read("cpuset.cpus.effective") != want {
        return TestResult::Fail("inheriting child cpuset is narrower than the online set");
    }
    // An explicit narrowing still applies (requested ∩ parent).
    if child.write("cpuset.cpus", b"0").is_err() || child.read("cpuset.cpus.effective") != "0\n" {
        return TestResult::Fail("explicit cpuset.cpus=0 not honoured");
    }
    TestResult::Pass
}
#[cfg(feature = "cgroup")]
narf_kernel_test::kernel_test_in!(
    "filesystem/cgroupfs",
    smoke_cpuset_root_effective_is_every_online_cpu
);

/// Descendant effective sets track ancestor writes, and partition
/// roots are validated rather than stored verbatim: a partition root
/// needs a non-empty set inside a parent partition, clear of sibling
/// partition roots; the hierarchy root cannot be demoted.
fn smoke_cpuset_descendant_recompute_and_partition_validation() -> narf_kernel_test::TestResult {
    use narf_kernel_test::TestResult;

    let root = CpuSetController.new_state(None);
    if root.read("cpuset.cpus.partition") != "root\n"
        || root.write("cpuset.cpus.partition", b"member").is_ok()
    {
        return TestResult::Fail("hierarchy root is not a fixed partition root");
    }
    // Descendant recompute: an inheriting grandchild follows a later
    // narrowing/widening write at its parent level.
    let parent = CpuSetController.new_state(Some(root.clone()));
    if parent.read("cpuset.cpus.partition") != "member\n" {
        return TestResult::Fail("child cpuset does not start as partition member");
    }
    let child = CpuSetController.new_state(Some(parent.clone()));
    if parent.write("cpuset.cpus", b"0").is_err() || child.read("cpuset.cpus.effective") != "0\n" {
        return TestResult::Fail("parent narrowing did not reach existing descendant");
    }
    if parent.write("cpuset.cpus", b"").is_err()
        || child.read("cpuset.cpus.effective") != root.read("cpuset.cpus.effective")
    {
        return TestResult::Fail("parent widening did not reach existing descendant");
    }
    // A partition may not take the root's last CPU, so the rest needs a
    // second one.
    if all_online_mask().count() < 2 {
        return TestResult::Pass;
    }
    // Partition validation: first sibling partition root on CPU 0 is
    // accepted; an overlapping sibling and an empty-set sibling are
    // refused, as is a partition root under a plain member.
    let part_a = CpuSetController.new_state(Some(root.clone()));
    if part_a.write("cpuset.cpus", b"0").is_err()
        || part_a.write("cpuset.cpus.partition", b"root").is_err()
    {
        return TestResult::Fail("valid partition root was refused");
    }
    let part_b = CpuSetController.new_state(Some(root.clone()));
    if part_b.write("cpuset.cpus", b"0").is_err()
        || part_b.write("cpuset.cpus.partition", b"root").is_ok()
    {
        return TestResult::Fail("overlapping sibling partition root was accepted");
    }
    let part_c = CpuSetController.new_state(Some(root.clone()));
    if part_c.write("cpuset.cpus.partition", b"isolated").is_ok() {
        return TestResult::Fail("empty partition root was accepted");
    }
    if part_a.write("cpuset.cpus", b"").is_ok() {
        return TestResult::Fail("partition root accepted an empty cpu set");
    }
    let member_child = CpuSetController.new_state(Some(parent.clone()));
    if member_child.write("cpuset.cpus", b"0").is_err()
        || member_child.write("cpuset.cpus.partition", b"root").is_ok()
    {
        return TestResult::Fail("partition root under a member was accepted");
    }
    TestResult::Pass
}
narf_kernel_test::kernel_test_in!(
    "filesystem/cgroupfs",
    smoke_cpuset_descendant_recompute_and_partition_validation
);

/// The `CpuSetState` behind a controller state, for the tests below.
fn cpuset_of(state: &TcbArc<dyn ControllerState>) -> &CpuSetState {
    state
        .as_any()
        .downcast_ref::<CpuSetState>()
        .expect("a cpuset controller state")
}

/// A partition root takes its CPUs away from its parent and its siblings,
/// an isolated one lists them in the root's `cpuset.cpus.isolated`, and
/// going back to member (or going away) hands them back. The root keeps at
/// least one CPU.
fn smoke_cpuset_partition_takes_cpus() -> narf_kernel_test::TestResult {
    use narf_kernel_test::TestResult;

    let online = all_online_mask();
    let Some(cpu) = online.last().filter(|_| online.count() >= 2) else {
        return TestResult::Skip("needs two online CPUs");
    };
    let cpu_text = alloc::format!("{cpu}");
    let cpu_line = alloc::format!("{cpu}\n");
    let rest = online.without(cpu);
    let rest_line = alloc::format!("{}\n", format_cpus(&rest));
    let all_line = alloc::format!("{}\n", format_cpus(&online));

    let root = CpuSetController.new_state(None);
    let member = CpuSetController.new_state(Some(root.clone()));
    let part = CpuSetController.new_state(Some(root.clone()));
    if part.write("cpuset.cpus", cpu_text.as_bytes()).is_err()
        || part.write("cpuset.cpus.partition", b"root").is_err()
    {
        return TestResult::Fail("a one-CPU partition root under the root was refused");
    }
    if part.read("cpuset.cpus.effective") != cpu_line
        || part.read("cpuset.cpus.exclusive.effective") != cpu_line
    {
        return TestResult::Fail("a partition root does not hold the CPU it claimed");
    }
    if root.read("cpuset.cpus.effective") != rest_line
        || member.read("cpuset.cpus.effective") != rest_line
    {
        return TestResult::Fail("the partition's CPU stayed in its parent's or sibling's set");
    }
    if cpuset_of(&root).binding_mask().contains(cpu) {
        return TestResult::Fail("tasks in the root may still run on the partition's CPU");
    }
    if root.read("cpuset.cpus.isolated") != "\n" {
        return TestResult::Fail("a plain partition root counted as isolated");
    }
    if part.write("cpuset.cpus.partition", b"isolated").is_err()
        || root.read("cpuset.cpus.isolated") != cpu_line
    {
        return TestResult::Fail("an isolated partition's CPU is not in cpuset.cpus.isolated");
    }
    // A second partition may not take the root's last CPUs.
    let greedy = CpuSetController.new_state(Some(root.clone()));
    if greedy
        .write("cpuset.cpus", format_cpus(&rest).as_bytes())
        .is_err()
        || greedy.write("cpuset.cpus.partition", b"root").is_ok()
    {
        return TestResult::Fail("a partition was allowed to take the root's last CPUs");
    }
    if part.write("cpuset.cpus.partition", b"member").is_err()
        || root.read("cpuset.cpus.effective") != all_line
        || root.read("cpuset.cpus.isolated") != "\n"
    {
        return TestResult::Fail("going back to member did not hand the CPU back");
    }
    // Removing a partition root hands its CPU back too.
    if part.write("cpuset.cpus.partition", b"root").is_err()
        || root.read("cpuset.cpus.effective") != rest_line
    {
        return TestResult::Fail("the partition root could not be made again");
    }
    drop(part);
    if root.read("cpuset.cpus.effective") != all_line {
        return TestResult::Fail("removing a partition root kept its CPU from the parent");
    }
    TestResult::Pass
}
narf_kernel_test::kernel_test_in!("filesystem/cgroupfs", smoke_cpuset_partition_takes_cpus);

/// `cpuset.cpus.exclusive`: inside the parent's pool, never overlapping a
/// sibling's, and what a partition root claims when it is set.
fn smoke_cpuset_exclusive_cpus() -> narf_kernel_test::TestResult {
    use narf_kernel_test::TestResult;

    let online = all_online_mask();
    let Some(cpu) = online.last().filter(|_| online.count() >= 2) else {
        return TestResult::Skip("needs two online CPUs");
    };
    let cpu_text = alloc::format!("{cpu}");
    let cpu_line = alloc::format!("{cpu}\n");

    let root = CpuSetController.new_state(None);
    if root.writable("cpuset.cpus.exclusive") && root.write("cpuset.cpus.exclusive", b"0").is_ok() {
        return TestResult::Fail("the root accepted cpuset.cpus.exclusive");
    }
    let a = CpuSetController.new_state(Some(root.clone()));
    let b = CpuSetController.new_state(Some(root.clone()));
    if a.write("cpuset.cpus.exclusive", cpu_text.as_bytes())
        .is_err()
        || a.read("cpuset.cpus.exclusive") != cpu_line
        || a.read("cpuset.cpus.exclusive.effective") != cpu_line
    {
        return TestResult::Fail("a valid cpuset.cpus.exclusive was refused or misread");
    }
    if b.write("cpuset.cpus.exclusive", cpu_text.as_bytes())
        .is_ok()
    {
        return TestResult::Fail("a sibling's exclusive CPU was granted twice");
    }
    let outside = alloc::format!("{}", MAX_CPUS - 1);
    if !online.contains(MAX_CPUS - 1)
        && a.write("cpuset.cpus.exclusive", outside.as_bytes()).is_ok()
    {
        return TestResult::Fail("an exclusive CPU outside the parent's pool was accepted");
    }
    // A member's exclusive CPUs are its children's pool.
    let child = CpuSetController.new_state(Some(a.clone()));
    let other = format_cpus(&online.without(cpu));
    if child
        .write("cpuset.cpus.exclusive", other.as_bytes())
        .is_ok()
        || child
            .write("cpuset.cpus.exclusive", cpu_text.as_bytes())
            .is_err()
    {
        return TestResult::Fail("a child's exclusive CPUs were not held to its parent's");
    }
    // The parent cannot trade away exclusive CPUs its child still names.
    if a.write("cpuset.cpus.exclusive", other.as_bytes()).is_ok() {
        return TestResult::Fail("a parent dropped exclusive CPUs its child still names");
    }
    if child.write("cpuset.cpus.exclusive", b"").is_err()
        || a.write("cpuset.cpus.exclusive", b"").is_err()
    {
        return TestResult::Fail("clearing cpuset.cpus.exclusive was refused");
    }
    // With cpuset.cpus empty, a partition root claims its exclusive CPUs.
    let rest_line = alloc::format!("{other}\n");
    if a.write("cpuset.cpus.exclusive", cpu_text.as_bytes())
        .is_err()
        || a.write("cpuset.cpus.partition", b"root").is_err()
        || a.read("cpuset.cpus.effective") != cpu_line
        || root.read("cpuset.cpus.effective") != rest_line
    {
        return TestResult::Fail("a partition root did not claim its exclusive CPUs");
    }
    TestResult::Pass
}
narf_kernel_test::kernel_test_in!("filesystem/cgroupfs", smoke_cpuset_exclusive_cpus);
