// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Controller abstraction for cgroup-v2.
//!
//! A [`Controller`] is a resource subsystem (pids, memory, cpu, io,
//! cpuset, misc, …). One global instance per controller is registered
//! at boot via [`register_controller`]; the set of registered
//! controllers is exactly what the root cgroup advertises in
//! `cgroup.controllers`.
//!
//! When a controller is *enabled* on a cgroup (its name appears in the
//! parent's `cgroup.subtree_control`), the core asks the controller for
//! a per-cgroup [`ControllerState`] via [`Controller::new_state`]. That
//! state object owns the controller's tunables and counters for that
//! one cgroup and renders/parses its interface files.
//!
//! # Hierarchy
//!
//! `ControllerState` objects are deliberately *self-contained*: each
//! holds its own counters, and the core (`mod.rs`) walks the cgroup
//! ancestor chain on every membership change, charging each level's
//! state in turn (the css-charging model from
//! `kernel/cgroup/cgroup.c`). Controllers therefore do not need a
//! back-reference to the cgroup tree. The one exception is
//! value *inheritance* (e.g. `cpuset.cpus.effective` derives from the
//! parent's effective mask): `new_state` is handed the parent cgroup's
//! state for the same controller (if any), which the controller may
//! downcast via [`ControllerState::as_any`].
//!
//! A move is never refused by a controller: "organisational operations are not
//! blocked by cgroup policies". Only a fork is ([`ControllerState::can_fork`]).

use alloc::string::String;
use alloc::vec::Vec;
use core::any::Any;
use narf_lib::tcb_arena::TcbVec;

use narf_lib::sync::IrqSafeSpinLock;

use super::CssRef;
use crate::FsError;
use narf_lib::tcb_arena::TcbArc;

/// A globally-registered resource controller. Stateless itself; it is
/// a factory for per-cgroup [`ControllerState`].
pub trait Controller: Send + Sync + 'static {
    /// Name as it appears in `cgroup.controllers` /
    /// `cgroup.subtree_control` (e.g. `"pids"`).
    fn name(&self) -> &'static str;

    /// Create per-cgroup state. `parent` is the same controller's state
    /// on the nearest ancestor cgroup that also has it active, for
    /// value inheritance (`None` if this is the topmost active level).
    fn new_state(&self, parent: Option<TcbArc<dyn ControllerState>>)
        -> TcbArc<dyn ControllerState>;
}

/// What a level says to one more task that is about to be forked into it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ForkCharge {
    /// It does not count tasks before they join.
    Uncounted,
    /// It has counted the task, until [`ControllerState::on_fork`] or
    /// [`ControllerState::cancel_fork`].
    Counted,
    /// It takes no more tasks, and has not counted this one.
    Refused,
}

/// Per-cgroup state for one controller.
///
/// Renders/parses the controller's interface files and accounts
/// membership through `can_fork` / `on_attach` / `on_detach`. The
/// core invokes the attach/detach hooks on *every* ancestor level that
/// has the controller active, so each state need only track its own
/// cgroup's charge.
pub trait ControllerState: Send + Sync + core::fmt::Debug + 'static {
    /// Interface file names exposed in the cgroup directory, e.g.
    /// `["pids.current", "pids.max", "pids.events"]`. Must be stable.
    fn files(&self) -> &'static [&'static str];

    /// Render a file's current content (full replacement on each read).
    fn read(&self, file: &str) -> String;

    /// Apply a write to a file. Default: read-only (EROFS-ish — maps to
    /// `FsError::ReadOnly`). Implementations parse `buf` and return
    /// `FsError::InvalidData` on malformed input.
    fn write(&self, _file: &str, _buf: &[u8]) -> Result<(), FsError> {
        Err(FsError::ReadOnly)
    }

    /// [`Self::write`] through a description with `O_NONBLOCK`.
    fn write_nonblocking(&self, file: &str, buf: &[u8]) -> Result<(), FsError> {
        self.write(file, buf)
    }

    /// Whether `file` accepts writes (drives the stat mode bits).
    fn writable(&self, _file: &str) -> bool {
        false
    }

    /// Linux `cgroup_subsys::can_fork`: one more task is to be forked into this
    /// level. Asked of every active level before fork or clone creates anything,
    /// and what is counted here is counted for the forks that ask next. A refusal
    /// is the fork's -EAGAIN.
    fn can_fork(&self) -> ForkCharge {
        ForkCharge::Uncounted
    }

    /// Linux `cgroup_subsys::cancel_fork`: the task that `can_fork` counted does
    /// not come.
    fn cancel_fork(&self) {}

    /// The task that `can_fork` counted joins this level as `pid`, in place of
    /// [`Self::on_attach`].
    fn on_fork(&self, pid: u64) {
        self.on_attach(pid);
    }

    /// Linux `cgroup_subsys::fork`: the new task with the Linux id `_tid`, a
    /// member of this level, can be reached now and has not run yet.
    fn post_fork(&self, _tid: u64) {}

    /// A fork was refused, by this level (`here`) or by one below it. Returns the files
    /// that say something new now.
    fn fork_refused(&self, _here: bool) -> &'static [&'static str] {
        &[]
    }

    /// A fork from this level, or from one below it that does not have the controller,
    /// was refused by some level. Returns whether that is to be logged.
    fn fork_failed(&self) -> bool {
        false
    }

    /// Commit: a process joined this cgroup level. Charge counters here.
    fn on_attach(&self, _pid: u64) {}

    /// A process left this cgroup level. Uncharge counters here.
    fn on_detach(&self, _pid: u64) {}

    /// Whether a process that exits is counted here until it is reaped, and hears of
    /// [`Self::on_release`] then in place of [`Self::on_detach`].
    fn counts_zombies(&self) -> bool {
        false
    }

    /// Linux `cgroup_subsys::release`: a process that was counted here when it exited
    /// was reaped. The controller may have been turned off for this level since.
    fn on_release(&self, _pid: u64) {}

    /// The controller was turned on for this level, which is new, and the task
    /// `id` is in it: `cgroup_update_dfl_csses` moves the tasks over. The levels
    /// above have it already.
    fn on_enable(&self, id: u64) {
        self.on_attach(id);
    }

    /// The controller was turned off for this level, which had the task `id`.
    /// It belongs to the levels above from now on.
    fn on_disable(&self, id: u64) {
        self.on_detach(id);
    }

    /// Where the state keeps the reference that says how long it is there for
    /// `cgroup.stat`. `None` for a controller that is not told there.
    fn css(&self) -> Option<&CssRef> {
        None
    }

    /// Downcast hook for parent-state inheritance (see module docs).
    fn as_any(&self) -> &dyn Any;
}

// ── Registry ────────────────────────────────────────────────────────

static CONTROLLERS: IrqSafeSpinLock<TcbVec<TcbArc<dyn Controller>>> =
    IrqSafeSpinLock::new(TcbVec::new());

/// Register a controller. Call at boot (e.g. from an initcall) before
/// userspace mounts cgroupfs. Idempotent on name: a second registration
/// of the same name is ignored.
pub fn register_controller(c: TcbArc<dyn Controller>) {
    narf_memory::debug_assert_shared(&*c);
    let mut g = CONTROLLERS.lock();
    if g.iter().any(|existing| existing.name() == c.name()) {
        return;
    }
    g.push(c);
}

/// Snapshot of every registered controller.
pub(crate) fn registered() -> Vec<TcbArc<dyn Controller>> {
    CONTROLLERS.lock().iter().cloned().collect()
}

/// Look up a registered controller by name.
pub(crate) fn find(name: &str) -> Option<TcbArc<dyn Controller>> {
    CONTROLLERS
        .lock()
        .iter()
        .find(|c| c.name() == name)
        .cloned()
}

#[doc(hidden)]
pub fn __test_reset_controllers() {
    CONTROLLERS.lock().clear();
}

/// cgroup-v2 `cgroup.subtree_control` enable/disable decision
/// (#4117; Linux kernel/cgroup/cgroup.c `cgroup_subtree_control_write`):
/// a controller may be enabled for children only if it is available
/// in the parent, and disabling is refused while children still
/// have it enabled or processes sit in a non-root cgroup with
/// domain controllers enabled (no internal processes rule).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CgroupControllerKind {
    Cpu,
    Memory,
    Io,
    Pids,
    Cpuset,
    Hugetlb,
    Misc,
    Rdma,
    Dmem,
}

pub const CGROUP_CONTROLLERS: &[(&str, CgroupControllerKind)] = &[
    ("cpu", CgroupControllerKind::Cpu),
    ("memory", CgroupControllerKind::Memory),
    ("io", CgroupControllerKind::Io),
    ("pids", CgroupControllerKind::Pids),
    ("cpuset", CgroupControllerKind::Cpuset),
    ("hugetlb", CgroupControllerKind::Hugetlb),
    ("misc", CgroupControllerKind::Misc),
    ("rdma", CgroupControllerKind::Rdma),
    ("dmem", CgroupControllerKind::Dmem),
];

pub fn cgroup_controller_by_name(name: &str) -> Option<CgroupControllerKind> {
    CGROUP_CONTROLLERS
        .iter()
        .find(|(n, _)| *n == name)
        .map(|(_, kind)| *kind)
}

/// Domain controllers (cpu/memory/io) trigger the no-internal-
/// processes rule; threaded controllers (pids, misc, rdma, dmem,
/// hugetlb, cpuset in threaded mode) do not.
pub const fn cgroup_controller_is_domain(kind: CgroupControllerKind) -> bool {
    matches!(
        kind,
        CgroupControllerKind::Cpu | CgroupControllerKind::Memory | CgroupControllerKind::Io
    )
}

#[derive(Clone, Copy, Debug, Default)]
pub struct SubtreeControlFacts {
    pub available_in_parent: bool,
    pub currently_enabled: bool,
    pub children_have_enabled: bool,
    pub has_internal_processes: bool,
    pub is_root: bool,
    pub is_threaded: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SubtreeControlVerdict {
    Enable,
    Disable,
    AlreadyEnabled,
    AlreadyDisabled,
    RefuseNotAvailable,
    RefuseChildrenEnabled,
    RefuseInternalProcesses,
}

pub fn cgroup_subtree_control_verdict(
    kind: CgroupControllerKind,
    enable: bool,
    facts: SubtreeControlFacts,
) -> SubtreeControlVerdict {
    if enable {
        if facts.currently_enabled {
            return SubtreeControlVerdict::AlreadyEnabled;
        }
        if !facts.available_in_parent && !facts.is_root {
            return SubtreeControlVerdict::RefuseNotAvailable;
        }
        if cgroup_controller_is_domain(kind)
            && facts.has_internal_processes
            && !facts.is_root
            && !facts.is_threaded
        {
            return SubtreeControlVerdict::RefuseInternalProcesses;
        }
        SubtreeControlVerdict::Enable
    } else {
        if !facts.currently_enabled {
            return SubtreeControlVerdict::AlreadyDisabled;
        }
        if facts.children_have_enabled {
            return SubtreeControlVerdict::RefuseChildrenEnabled;
        }
        SubtreeControlVerdict::Disable
    }
}

/// Parse a subtree_control write: space-separated `+cpu -memory`
/// tokens. A bare name without +/- is invalid in cgroup-v2.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SubtreeControlToken {
    pub kind: CgroupControllerKind,
    pub enable: bool,
}

pub fn cgroup_parse_subtree_token(token: &str) -> Option<SubtreeControlToken> {
    let (enable, name) = match token.as_bytes().first() {
        Some(b'+') => (true, &token[1..]),
        Some(b'-') => (false, &token[1..]),
        _ => return None,
    };
    Some(SubtreeControlToken {
        kind: cgroup_controller_by_name(name)?,
        enable,
    })
}

/// `cgroup.type` decision: domain, threaded, domain invalid.
/// A cgroup becomes threaded only via explicit write and only if
/// no domain controller is enabled in its subtree.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CgroupType {
    Domain,
    Threaded,
    DomainInvalid,
}

pub fn cgroup_type_verdict(
    parent: CgroupType,
    requested_threaded: bool,
    domain_controllers_enabled: bool,
) -> CgroupType {
    if requested_threaded && !domain_controllers_enabled {
        CgroupType::Threaded
    } else if parent == CgroupType::Threaded && domain_controllers_enabled {
        CgroupType::DomainInvalid
    } else {
        CgroupType::Domain
    }
}

#[cfg(test)]
mod wave3_cgroup_subtree_control_tests {
    use super::*;

    fn facts() -> SubtreeControlFacts {
        SubtreeControlFacts {
            available_in_parent: true,
            ..Default::default()
        }
    }

    #[test]
    fn enable_disable_matrix() {
        assert_eq!(
            cgroup_subtree_control_verdict(CgroupControllerKind::Cpu, true, facts()),
            SubtreeControlVerdict::Enable
        );
        assert_eq!(
            cgroup_subtree_control_verdict(
                CgroupControllerKind::Cpu,
                true,
                SubtreeControlFacts {
                    available_in_parent: false,
                    ..facts()
                }
            ),
            SubtreeControlVerdict::RefuseNotAvailable
        );
        assert_eq!(
            cgroup_subtree_control_verdict(
                CgroupControllerKind::Memory,
                true,
                SubtreeControlFacts {
                    has_internal_processes: true,
                    ..facts()
                }
            ),
            SubtreeControlVerdict::RefuseInternalProcesses
        );
        // Threaded controllers are exempt from the internal-process rule.
        assert_eq!(
            cgroup_subtree_control_verdict(
                CgroupControllerKind::Pids,
                true,
                SubtreeControlFacts {
                    has_internal_processes: true,
                    ..facts()
                }
            ),
            SubtreeControlVerdict::Enable
        );
        assert_eq!(
            cgroup_subtree_control_verdict(
                CgroupControllerKind::Cpu,
                false,
                SubtreeControlFacts {
                    currently_enabled: true,
                    children_have_enabled: true,
                    ..facts()
                }
            ),
            SubtreeControlVerdict::RefuseChildrenEnabled
        );
    }

    #[test]
    fn token_parse() {
        assert_eq!(
            cgroup_parse_subtree_token("+cpu"),
            Some(SubtreeControlToken {
                kind: CgroupControllerKind::Cpu,
                enable: true
            })
        );
        assert_eq!(
            cgroup_parse_subtree_token("-memory"),
            Some(SubtreeControlToken {
                kind: CgroupControllerKind::Memory,
                enable: false
            })
        );
        assert_eq!(cgroup_parse_subtree_token("cpu"), None);
        assert_eq!(cgroup_parse_subtree_token("+bogus"), None);
    }

    #[test]
    fn type_decision() {
        assert_eq!(
            cgroup_type_verdict(CgroupType::Domain, true, false),
            CgroupType::Threaded
        );
        assert_eq!(
            cgroup_type_verdict(CgroupType::Threaded, false, true),
            CgroupType::DomainInvalid
        );
    }
}
