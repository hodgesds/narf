// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Multi-task / multi-thread tree restore ordering and
//! all-or-nothing tree execution (#4054/#4157 remainders),
//! plus reopened-file identity verification (#4261).
//!
//! The single-task executor ([`crate::executor`]) sequences one
//! plan; a checkpointed tree needs three more guarantees before
//! a production backend may run it:
//!
//! - parents restore before children (a child's ppid must name
//!   an already-restored task), thread ids are unique across
//!   the whole tree and never collide with another task's pid,
//!   and cycles/orphans/duplicate pids refuse by name before
//!   any backend call;
//! - execution is all-or-nothing for the tree: if task N
//!   fails, every already-restored task is killed in reverse
//!   restore order, so no partial tree is left running;
//! - a reopened mapped file must prove it is the file the
//!   image recorded (size, and build-id / checksum when the
//!   image carries them) before it is mapped — a replaced or
//!   truncated file refuses by name, never maps silently.
//!
//! Connected TCP, GPU/device fds, io_uring rings and BPF maps
//! refuse upstream in the plan gate and have no representation
//! here; this module cannot resurrect them.

extern crate alloc;

use alloc::vec::Vec;
use core::fmt;

use crate::executor::{execute_journaled, ExecError, ExecJournal, RestoreBackend};
use crate::restore::RestorePlan;
use crate::PstreeEntry;

/// Why a checkpointed tree cannot be restored as a tree.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TreeRefusal {
    Empty,
    DuplicatePid {
        pid: u32,
    },
    ZeroPid,
    /// A task's parent is not in the tree (and is not the
    /// declared external root parent).
    Orphan {
        pid: u32,
        ppid: u32,
    },
    /// Parent chain cycles; named pid is on the cycle.
    Cycle {
        pid: u32,
    },
    /// A thread id repeats, or equals another task's pid.
    ThreadCollision {
        tid: u32,
    },
    /// A task lists no threads (leader must be present).
    NoThreads {
        pid: u32,
    },
    /// Leader thread id differs from the task pid.
    LeaderMismatch {
        pid: u32,
        leader: u32,
    },
    /// Plans supplied do not match the pstree exactly.
    PlanMismatch(&'static str),
}

impl fmt::Display for TreeRefusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Empty => write!(f, "checkpoint tree is empty"),
            Self::DuplicatePid { pid } => write!(f, "duplicate pid {pid} in pstree"),
            Self::ZeroPid => write!(f, "pstree contains pid 0"),
            Self::Orphan { pid, ppid } => {
                write!(f, "task {pid} parent {ppid} is not in the tree")
            }
            Self::Cycle { pid } => write!(f, "pstree parent cycle through pid {pid}"),
            Self::ThreadCollision { tid } => {
                write!(f, "thread id {tid} repeats or collides with a pid")
            }
            Self::NoThreads { pid } => write!(f, "task {pid} lists no threads"),
            Self::LeaderMismatch { pid, leader } => {
                write!(f, "task {pid} leader thread is {leader}")
            }
            Self::PlanMismatch(what) => write!(f, "tree plan mismatch: {what}"),
        }
    }
}

/// A validated restore order: indices into the pstree slice,
/// parents strictly before children, siblings in image order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TreeOrder {
    pub order: Vec<usize>,
    pub total_threads: usize,
}

/// Validate `pstree` and compute the restore order.
/// `external_ppid` is the parent of the tree root outside the
/// image (0 when the root is reparented to the restorer).
pub fn plan_tree(pstree: &[PstreeEntry], external_ppid: u32) -> Result<TreeOrder, TreeRefusal> {
    if pstree.is_empty() {
        return Err(TreeRefusal::Empty);
    }
    for (i, entry) in pstree.iter().enumerate() {
        if entry.pid == 0 {
            return Err(TreeRefusal::ZeroPid);
        }
        if pstree[..i].iter().any(|e| e.pid == entry.pid) {
            return Err(TreeRefusal::DuplicatePid { pid: entry.pid });
        }
        if entry.threads.is_empty() {
            return Err(TreeRefusal::NoThreads { pid: entry.pid });
        }
        if entry.threads[0] != entry.pid {
            return Err(TreeRefusal::LeaderMismatch {
                pid: entry.pid,
                leader: entry.threads[0],
            });
        }
        if entry.ppid != external_ppid && !pstree.iter().any(|e| e.pid == entry.ppid) {
            return Err(TreeRefusal::Orphan {
                pid: entry.pid,
                ppid: entry.ppid,
            });
        }
    }
    // Thread ids unique tree-wide and disjoint from other pids.
    let mut tids: Vec<u32> = Vec::new();
    for entry in pstree {
        for &tid in &entry.threads {
            if tids.contains(&tid) || pstree.iter().any(|e| e.pid == tid && e.pid != entry.pid) {
                return Err(TreeRefusal::ThreadCollision { tid });
            }
            tids.push(tid);
        }
    }
    // Kahn topological order, stable in image order. Anything
    // left over is on (or hangs off) a parent cycle.
    let mut done = alloc::vec![false; pstree.len()];
    let mut order = Vec::with_capacity(pstree.len());
    loop {
        let mut progressed = false;
        for (i, entry) in pstree.iter().enumerate() {
            if done[i] {
                continue;
            }
            let parent_done = entry.ppid == external_ppid
                || pstree
                    .iter()
                    .position(|e| e.pid == entry.ppid)
                    .is_some_and(|p| done[p]);
            if parent_done {
                done[i] = true;
                order.push(i);
                progressed = true;
            }
        }
        if order.len() == pstree.len() {
            break;
        }
        if !progressed {
            let pid = pstree
                .iter()
                .zip(&done)
                .find(|(_, d)| !**d)
                .map(|(e, _)| e.pid)
                .unwrap_or(0);
            return Err(TreeRefusal::Cycle { pid });
        }
    }
    Ok(TreeOrder {
        order,
        total_threads: tids.len(),
    })
}

/// Identity a reopened file must match before mapping (#4261).
/// `build_id`/`checksum` are checked only when the image
/// recorded them; a recorded value the reopened file cannot
/// produce is a mismatch, not a skip.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileIdentity {
    pub size: u64,
    pub build_id: Option<Vec<u8>>,
    pub checksum: Option<u32>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IdentityRefusal {
    SizeMismatch { recorded: u64, actual: u64 },
    BuildIdMismatch,
    BuildIdMissing,
    ChecksumMismatch { recorded: u32, actual: u32 },
    ChecksumMissing,
}

impl fmt::Display for IdentityRefusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::SizeMismatch { recorded, actual } => {
                write!(f, "file size {actual} != recorded {recorded}")
            }
            Self::BuildIdMismatch => write!(f, "file build-id differs from image"),
            Self::BuildIdMissing => {
                write!(f, "image recorded a build-id the file does not carry")
            }
            Self::ChecksumMismatch { recorded, actual } => {
                write!(f, "file checksum {actual:#x} != recorded {recorded:#x}")
            }
            Self::ChecksumMissing => {
                write!(f, "image recorded a checksum that was not computed")
            }
        }
    }
}

/// Verify a reopened file against the recorded identity.
pub fn verify_file_identity(
    recorded: &FileIdentity,
    actual: &FileIdentity,
) -> Result<(), IdentityRefusal> {
    if recorded.size != actual.size {
        return Err(IdentityRefusal::SizeMismatch {
            recorded: recorded.size,
            actual: actual.size,
        });
    }
    match (&recorded.build_id, &actual.build_id) {
        (Some(want), Some(got)) if want != got => return Err(IdentityRefusal::BuildIdMismatch),
        (Some(_), None) => return Err(IdentityRefusal::BuildIdMissing),
        _ => {}
    }
    match (recorded.checksum, actual.checksum) {
        (Some(want), Some(got)) if want != got => {
            return Err(IdentityRefusal::ChecksumMismatch {
                recorded: want,
                actual: got,
            })
        }
        (Some(_), None) => return Err(IdentityRefusal::ChecksumMissing),
        _ => {}
    }
    Ok(())
}

/// Backend that can also tear down an already-restored task,
/// for tree-wide all-or-nothing rollback.
pub trait TreeBackend: RestoreBackend {
    /// Kill and reap a task restored earlier in this tree run.
    fn kill_restored(&mut self, image_pid: u32);
}

/// Outcome of a tree run: per-task journals in restore order
/// plus the image pids rolled back on failure.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TreeJournal {
    pub tasks: Vec<(u32, ExecJournal)>,
    pub rolled_back: Vec<u32>,
}

/// Execute one plan per pstree entry, parents first. `plans`
/// must align with `pstree` by index and image pid. On any
/// task failure, already-restored tasks are killed in reverse
/// order and the failing task's error is returned; the failed
/// task itself was already killed by the single-task executor.
pub fn execute_tree<B: TreeBackend>(
    pstree: &[PstreeEntry],
    plans: &[RestorePlan],
    external_ppid: u32,
    backend: &mut B,
) -> (TreeJournal, Result<(), ExecError<B::Error>>) {
    let mut journal = TreeJournal {
        tasks: Vec::new(),
        rolled_back: Vec::new(),
    };
    let order = match plan_tree(pstree, external_ppid) {
        Ok(order) => order,
        Err(_) => {
            return (
                journal,
                Err(ExecError::Malformed(
                    crate::executor::MalformedPlan::PidClaim("tree order refused"),
                )),
            )
        }
    };
    if plans.len() != pstree.len()
        || plans
            .iter()
            .zip(pstree)
            .any(|(plan, entry)| plan.image_pid != entry.pid)
    {
        return (
            journal,
            Err(ExecError::Malformed(
                crate::executor::MalformedPlan::PidClaim("plans do not match pstree"),
            )),
        );
    }
    let mut restored: Vec<u32> = Vec::new();
    for &index in &order.order {
        let plan = &plans[index];
        let (task_journal, result) = execute_journaled(plan, backend);
        journal.tasks.push((plan.image_pid, task_journal));
        match result {
            Ok(()) => restored.push(plan.image_pid),
            Err(error) => {
                for pid in restored.iter().rev() {
                    backend.kill_restored(*pid);
                    journal.rolled_back.push(*pid);
                }
                return (journal, Err(error));
            }
        }
    }
    (journal, Ok(()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mapped_files::MappedFilePlan;
    use crate::restore::RestoreStep;
    use crate::sockets::SocketPlan;
    use alloc::vec;

    fn entry(pid: u32, ppid: u32, threads: Vec<u32>) -> PstreeEntry {
        PstreeEntry {
            pid,
            ppid,
            pgid: pid,
            sid: pid,
            threads,
        }
    }

    fn plan(pid: u32) -> RestorePlan {
        RestorePlan {
            image_pid: pid,
            image_pgid: pid,
            image_sid: pid,
            pid_renumbered: true,
            stdio: Vec::new(),
            mapped_files: MappedFilePlan {
                vmas: Vec::new(),
                shared_groups: Vec::new(),
            },
            sockets: SocketPlan {
                sockets: Vec::new(),
            },
            seams: Vec::new(),
            steps: vec![
                RestoreStep::ForkStoppedChild,
                RestoreStep::OpenMappedFiles,
                RestoreStep::MapVmas,
                RestoreStep::PopulatePages,
                RestoreStep::InstallSignals,
                RestoreStep::ResumeAtSavedRip,
            ],
        }
    }

    #[test]
    fn parents_restore_before_children() {
        let tree = vec![
            entry(30, 20, vec![30]),
            entry(10, 0, vec![10, 11]),
            entry(20, 10, vec![20]),
        ];
        let order = plan_tree(&tree, 0).unwrap();
        let pids: Vec<u32> = order.order.iter().map(|&i| tree[i].pid).collect();
        assert_eq!(pids, vec![10, 20, 30]);
        assert_eq!(order.total_threads, 4);
    }

    #[test]
    fn cycle_orphan_and_thread_collision_refuse() {
        let cycle = vec![entry(10, 20, vec![10]), entry(20, 10, vec![20])];
        assert!(matches!(
            plan_tree(&cycle, 0),
            Err(TreeRefusal::Cycle { .. })
        ));
        let orphan = vec![entry(10, 99, vec![10])];
        assert_eq!(
            plan_tree(&orphan, 0),
            Err(TreeRefusal::Orphan { pid: 10, ppid: 99 })
        );
        let collide = vec![entry(10, 0, vec![10, 20]), entry(20, 10, vec![20])];
        assert_eq!(
            plan_tree(&collide, 0),
            Err(TreeRefusal::ThreadCollision { tid: 20 })
        );
    }

    #[test]
    fn identity_mismatch_refuses_by_name() {
        let recorded = FileIdentity {
            size: 4096,
            build_id: Some(vec![1, 2, 3]),
            checksum: Some(7),
        };
        assert!(verify_file_identity(&recorded, &recorded).is_ok());
        let mut truncated = recorded.clone();
        truncated.size = 2048;
        assert!(matches!(
            verify_file_identity(&recorded, &truncated),
            Err(IdentityRefusal::SizeMismatch { .. })
        ));
        let mut no_build_id = recorded.clone();
        no_build_id.build_id = None;
        assert_eq!(
            verify_file_identity(&recorded, &no_build_id),
            Err(IdentityRefusal::BuildIdMissing)
        );
    }

    #[derive(Default)]
    struct FailSecond {
        forks: usize,
        killed_restored: Vec<u32>,
    }

    impl RestoreBackend for FailSecond {
        type Error = &'static str;
        fn fork_stopped_child(&mut self, _: &RestorePlan) -> Result<(), Self::Error> {
            self.forks += 1;
            if self.forks == 2 {
                Err("fork refused")
            } else {
                Ok(())
            }
        }
        fn install_stdio(&mut self, _: u32, _: crate::FdType) -> Result<(), Self::Error> {
            Ok(())
        }
        fn open_mapped_files(&mut self, _: &RestorePlan) -> Result<(), Self::Error> {
            Ok(())
        }
        fn map_vmas(&mut self, _: &RestorePlan) -> Result<(), Self::Error> {
            Ok(())
        }
        fn populate_pages(&mut self, _: &RestorePlan) -> Result<(), Self::Error> {
            Ok(())
        }
        fn create_socket(&mut self, _: &crate::sockets::PlannedSocket) -> Result<(), Self::Error> {
            Ok(())
        }
        fn install_signals(&mut self, _: &RestorePlan) -> Result<(), Self::Error> {
            Ok(())
        }
        fn resume_at_saved_rip(&mut self, _: &RestorePlan) -> Result<(), Self::Error> {
            Ok(())
        }
        fn kill_child(&mut self) {}
    }

    impl TreeBackend for FailSecond {
        fn kill_restored(&mut self, image_pid: u32) {
            self.killed_restored.push(image_pid);
        }
    }

    #[test]
    fn tree_failure_rolls_back_restored_tasks() {
        let tree = vec![entry(10, 0, vec![10]), entry(20, 10, vec![20])];
        let plans = vec![plan(10), plan(20)];
        let mut backend = FailSecond::default();
        let (journal, result) = execute_tree(&tree, &plans, 0, &mut backend);
        assert!(result.is_err());
        assert_eq!(journal.rolled_back, vec![10]);
        assert_eq!(backend.killed_restored, vec![10]);
    }
}
