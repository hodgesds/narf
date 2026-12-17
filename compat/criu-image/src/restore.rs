//! CRIU restore slice 1 — single static process: the restore *plan*.
//!
//! Slice 1 of #4054 is "one thread, anon+file VMAs, regs/TLS/FPU, signal
//! mask/handlers, creds = caller's own; restorer blob + sigreturn
//! resume". The executor for that (fork → map → populate → resume at
//! saved RIP) needs `mm-<pid>.img` / `core-<tid>.img` decoding plus the
//! restorer blob, which are the next sub-slices. This module is the
//! gate in front of it, and it is deliberately the first thing built:
//! restore is all-or-nothing, so every refusal must be decidable
//! *before* any tree is built, from the images slice 0 already decodes
//! (inventory, pstree, fdinfo, inet heads).
//!
//! [`plan_single_static`] either returns a complete, ordered
//! [`RestorePlan`] for exactly the slice-1 shape, or refuses naming the
//! first thing outside it. It never produces a partial plan:
//!
//! - exactly one task, exactly one thread, thread id == pid (a
//!   multi-threaded or multi-process image is slice 3, refused here);
//! - no fds beyond stdio (0/1/2), and stdio only as REG or TTY —
//!   anything else (pipe, socket, epoll, …) is slice 4/5. The slice-0
//!   named refusals still fire first for EXT (GPU/device/io_uring),
//!   BPFMAP, and connected TCP, so those are refused *by name*, never
//!   as a generic "extra fd";
//! - inventory `lsm_type != 0` refuses: restoring without the LSM label
//!   would leave the task less confined than the image says (#4054
//!   security), and no LSM-restore seam exists yet;
//! - duplicate fd numbers and duplicate pstree pids refuse (corrupt
//!   image, not a shape to approximate).
//!
//! PID preservation is slice 3 (lean 4): the plan records the image pid
//! and flags `pid_renumbered` so the executor's disclosure is in the
//! plan, not an afterthought. Creds are the caller's own by
//! construction in slice 1 — the plan carries no uid/cap claim from the
//! image, so there is nothing here that could widen privilege.

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;

use crate::{classify_fd_table, FdType, FdinfoEntry, InetSkHead, Inventory, PstreeEntry, Refusal};

/// Why a slice-1 restore plan was refused. Wraps the slice-0
/// [`Refusal`] for parser/classifier refusals so callers match one type.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PlanRefusal {
    /// Parser or fd-classifier refusal (includes the named GPU /
    /// io_uring / BPF / connected-TCP fd refusals).
    Image(Refusal),
    /// Pstree does not hold exactly one task.
    TaskCount { got: usize },
    /// The single task is not single-threaded (slice 3).
    ThreadCount { pid: u32, got: usize },
    /// The sole thread id is not the pid (corrupt or slice 3 shape).
    ThreadNotLeader { pid: u32, tid: u32 },
    /// Same pid twice in the pstree.
    DuplicatePid { pid: u32 },
    /// An fd beyond stdio (slice 4/5), named.
    FdBeyondStdio { fd: u32, fd_type: FdType },
    /// A stdio fd of a type slice 1 cannot recreate, named.
    StdioType { fd: u32, fd_type: FdType },
    /// Same fd number twice in the fd table.
    DuplicateFd { fd: u32 },
    /// Inventory was dumped under an LSM; no label-restore seam yet.
    LsmLabel { lsm_type: u32 },
}

impl fmt::Display for PlanRefusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Image(r) => write!(f, "{r}"),
            Self::TaskCount { got } => {
                write!(f, "slice 1 restores one task, image has {got}")
            }
            Self::ThreadCount { pid, got } => {
                write!(f, "pid {pid}: slice 1 restores one thread, image has {got}")
            }
            Self::ThreadNotLeader { pid, tid } => {
                write!(f, "pid {pid}: sole thread is {tid}, not the leader")
            }
            Self::DuplicatePid { pid } => write!(f, "pid {pid} appears twice in pstree"),
            Self::FdBeyondStdio { fd, fd_type } => write!(
                f,
                "fd {fd} ({}) is beyond stdio; slice 1 restores stdio only",
                fd_type.name()
            ),
            Self::StdioType { fd, fd_type } => write!(
                f,
                "stdio fd {fd} is {}, slice 1 recreates REG/TTY stdio only",
                fd_type.name()
            ),
            Self::DuplicateFd { fd } => write!(f, "fd {fd} appears twice in fdinfo"),
            Self::LsmLabel { lsm_type } => write!(
                f,
                "image dumped under LSM type {lsm_type}; no label-restore seam, \
                 refusing rather than restoring less confined"
            ),
        }
    }
}

impl From<Refusal> for PlanRefusal {
    fn from(r: Refusal) -> Self {
        Self::Image(r)
    }
}

pub type PlanResult<T> = core::result::Result<T, PlanRefusal>;

/// One ordered step of the slice-1 restore. The executor (next
/// sub-slice) runs these in order against a stopped child and resumes
/// only after the last one; any failure kills the child — no partial
/// tree is ever left running (#4054 validation plan).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RestoreStep {
    /// Fork the stopped child the rest of the plan is applied to.
    /// Creds are the caller's own (slice 1); no image cred claim.
    ForkStoppedChild,
    /// Recreate one stdio fd at its original number.
    InstallStdio { fd: u32, fd_type: FdType },
    /// Map VMAs from `mm-<pid>.img` at their original addresses
    /// (anon + file-backed; decoder is the next sub-slice).
    MapVmas,
    /// Populate dirty/private pages from pagemap/pages images.
    PopulatePages,
    /// Install signal handlers + blocked mask from core/sigact.
    InstallSignals,
    /// Restorer blob installs regs/TLS/FPU and `sigreturn`s into the
    /// checkpointed instruction pointer. Last step before resume.
    ResumeAtSavedRip,
}

/// A complete slice-1 restore plan: everything the executor needs that
/// slice-0 images can already decide, in execution order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RestorePlan {
    /// Pid in the image. Slice 1 renumbers (lean 4: preservation is
    /// slice 3); `pid_renumbered` makes that disclosure explicit.
    pub image_pid: u32,
    pub image_pgid: u32,
    pub image_sid: u32,
    pub pid_renumbered: bool,
    /// Stdio fds to recreate, sorted by fd number.
    pub stdio: Vec<FdinfoEntry>,
    pub steps: Vec<RestoreStep>,
}

/// Inputs to the slice-1 gate: the slice-0-decoded images plus the
/// resolvers the fd classifier needs (inet heads and EXT descriptors
/// by open-file-description id).
pub struct Slice1Image<'a> {
    pub inventory: &'a Inventory,
    pub pstree: &'a [PstreeEntry],
    pub fdinfo: &'a [FdinfoEntry],
    pub inet_by_id: &'a dyn Fn(u32) -> Option<InetSkHead>,
    pub ext_name_by_id: &'a dyn Fn(u32) -> Option<String>,
}

impl core::fmt::Debug for Slice1Image<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Slice1Image")
            .field("inventory", self.inventory)
            .field("pstree", &self.pstree)
            .field("fdinfo", &self.fdinfo)
            .finish_non_exhaustive()
    }
}

/// Decide the slice-1 restore plan, or refuse naming why not.
///
/// Refusal order is deliberate: the named fd refusals (EXT/GPU/
/// io_uring, BPFMAP, connected TCP) are classified first so they are
/// never masked by a generic shape refusal, then tree shape, then the
/// stdio-only fd shape, then the LSM confinement check.
pub fn plan_single_static(image: &Slice1Image<'_>) -> PlanResult<RestorePlan> {
    classify_fd_table(image.fdinfo, image.inet_by_id, image.ext_name_by_id)?;

    let mut seen_pids: Vec<u32> = Vec::new();
    for entry in image.pstree {
        if seen_pids.contains(&entry.pid) {
            return Err(PlanRefusal::DuplicatePid { pid: entry.pid });
        }
        seen_pids.push(entry.pid);
    }
    let [task] = image.pstree else {
        return Err(PlanRefusal::TaskCount {
            got: image.pstree.len(),
        });
    };
    let [tid] = task.threads.as_slice() else {
        return Err(PlanRefusal::ThreadCount {
            pid: task.pid,
            got: task.threads.len(),
        });
    };
    if *tid != task.pid {
        return Err(PlanRefusal::ThreadNotLeader {
            pid: task.pid,
            tid: *tid,
        });
    }

    let mut stdio: Vec<FdinfoEntry> = Vec::new();
    for entry in image.fdinfo {
        if stdio.iter().any(|e| e.fd == entry.fd) {
            return Err(PlanRefusal::DuplicateFd { fd: entry.fd });
        }
        if entry.fd > 2 {
            return Err(PlanRefusal::FdBeyondStdio {
                fd: entry.fd,
                fd_type: entry.fd_type,
            });
        }
        match entry.fd_type {
            FdType::Reg | FdType::Tty => stdio.push(entry.clone()),
            fd_type => {
                return Err(PlanRefusal::StdioType {
                    fd: entry.fd,
                    fd_type,
                })
            }
        }
    }
    stdio.sort_by_key(|e| e.fd);

    if image.inventory.lsm_type != 0 {
        return Err(PlanRefusal::LsmLabel {
            lsm_type: image.inventory.lsm_type,
        });
    }

    let mut steps = alloc::vec![RestoreStep::ForkStoppedChild];
    steps.extend(stdio.iter().map(|e| RestoreStep::InstallStdio {
        fd: e.fd,
        fd_type: e.fd_type,
    }));
    steps.extend([
        RestoreStep::MapVmas,
        RestoreStep::PopulatePages,
        RestoreStep::InstallSignals,
        RestoreStep::ResumeAtSavedRip,
    ]);

    Ok(RestorePlan {
        image_pid: task.pid,
        image_pgid: task.pgid,
        image_sid: task.sid,
        pid_renumbered: true,
        stdio,
        steps,
    })
}
