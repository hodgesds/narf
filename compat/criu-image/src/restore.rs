//! CRIU restore slice 1 — single static process: the restore *plan*.
//!
//! Slice 1 of #4054 is "one thread, anon+file VMAs, regs/TLS/FPU, signal
//! mask/handlers, creds = caller's own; restorer blob + sigreturn
//! resume". The executor for that (fork → map → populate → resume at
//! saved RIP) is [`crate::executor`] over the production backend
//! ([`crate::production`]), consuming the `mm-<pid>.img` /
//! `core-<tid>.img` decoding in [`crate::mm_core`]. This module is the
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

use crate::mapped_files::{GhostFile, MappedFilePlan, VmaBacking};
use crate::restore_seams::{plan_restore_seams, CallerIds, SeamOp};
use crate::sockets::SocketPlan;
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
    /// Pid/pgid/sid is zero: no such task identity exists.
    ZeroTaskId { pid: u32, pgid: u32, sid: u32 },
    /// Same tid twice in one task's thread set (corrupt image;
    /// slice 3 would restore the thread twice).
    DuplicateTid { pid: u32, tid: u32 },
    /// An fd beyond stdio (slice 4/5), named.
    FdBeyondStdio { fd: u32, fd_type: FdType },
    /// A stdio fd of a type slice 1 cannot recreate, named.
    StdioType { fd: u32, fd_type: FdType },
    /// Same fd number twice in the fd table.
    DuplicateFd { fd: u32 },
    /// Inventory was dumped under an LSM; no label-restore seam yet.
    LsmLabel { lsm_type: u32 },
    /// A planned socket fd collides with a stdio fd or another
    /// planned socket: recreating both would clobber one of them.
    SocketFdCollision { fd: u32 },
    /// The mapped-file plan handed to the executor wiring is
    /// internally inconsistent (hand-built or stale): shared
    /// groups must partition the shared VMAs by identity, and
    /// file VMAs must carry the path the executor will open.
    MappedPlanInconsistent { what: &'static str },
    /// Seam planning (ghost materialisation / shared opens /
    /// socket order, #4261/#4262) refused the combined plan;
    /// carries the seam planner's named refusal verbatim.
    SeamRefused { what: String },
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
            Self::ZeroTaskId { pid, pgid, sid } => {
                write!(
                    f,
                    "pstree task identity pid={pid} pgid={pgid} sid={sid} contains zero"
                )
            }
            Self::DuplicateTid { pid, tid } => {
                write!(f, "pid {pid}: tid {tid} appears twice in the thread set")
            }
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
            Self::SocketFdCollision { fd } => write!(
                f,
                "socket fd {fd} collides with a stdio or another socket fd"
            ),
            Self::MappedPlanInconsistent { what } => {
                write!(f, "mapped-file plan is inconsistent: {what}")
            }
            Self::SeamRefused { what } => {
                write!(f, "restore seam planning refused: {what}")
            }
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
    /// Open each distinct mapped file once (and create each
    /// anon-shared object once) so `MapVmas` maps every VMA of a
    /// shared group from the same open description / object
    /// (#4261). Always present, even with no file VMAs, so the
    /// executor shape is uniform. Temporary fds must not
    /// clobber any restored fd (stdio or socket).
    OpenMappedFiles,
    /// Map VMAs from `mm-<pid>.img` at their original addresses
    /// per the plan's mapped-file plan (kernel-provided VMAs
    /// map nothing).
    MapVmas,
    /// Populate pages from pagemap/pages images, by the run
    /// disposition of each VMA's backing: anon copy, file-private
    /// COW overlay (never into the file), file-shared
    /// write-through (never a private copy).
    PopulatePages,
    /// Recreate one planned socket at its original fd (#4262):
    /// listening TCP, bound/unbound UDP, bound/listening unix.
    /// Connected TCP/unix/UDP never reach here — the socket plan
    /// gate refused them by name. Sockets are created after
    /// population and before signals/resume, so a bound or
    /// listening socket becomes visible as late as possible and
    /// a bind failure still kills the stopped child.
    CreateSocket { fd: u32 },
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
    /// Mapped-file plan for `OpenMappedFiles`/`MapVmas`/
    /// `PopulatePages`; empty until
    /// [`extend_with_mapped_files_and_sockets`] attaches one.
    pub mapped_files: MappedFilePlan,
    /// Socket plan for the `CreateSocket` steps; empty until
    /// [`extend_with_mapped_files_and_sockets`] attaches one.
    pub sockets: SocketPlan,
    /// Seam operations planned by
    /// [`extend_with_mapped_files_sockets_and_seams`]: ghost
    /// materialisation (never a path reopen), one temp fd per
    /// shared identity, VMA maps, temp closes, socket
    /// create/bind/listen/shutdown. Empty until that wiring
    /// runs; the executor revalidates a non-empty list
    /// against the mapped/socket plans before any backend
    /// call, so a hand-edited op list cannot open a ghost by
    /// path or split a shared group.
    pub seams: Vec<SeamOp>,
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

/// Validate one task's thread set for restore (slice-3 prep for
/// #4054): non-empty, leader (`tid == pid`) present, no duplicate
/// tids. Returns the tids in executor order — leader first, then
/// ascending — so a multi-thread executor never has to re-derive
/// which thread installs regs/signals first. Slice 1 still refuses
/// more than one thread in [`plan_single_static`]; this gate runs
/// first so a corrupt thread set is named corrupt, not merely
/// "too many threads". Connected-TCP/GPU/io_uring fd refusals are
/// unaffected (classified before tree shape).
pub fn validate_thread_set(task: &PstreeEntry) -> PlanResult<Vec<u32>> {
    if task.threads.is_empty() {
        return Err(PlanRefusal::ThreadCount {
            pid: task.pid,
            got: 0,
        });
    }
    let mut seen: Vec<u32> = Vec::new();
    for tid in &task.threads {
        if seen.contains(tid) {
            return Err(PlanRefusal::DuplicateTid {
                pid: task.pid,
                tid: *tid,
            });
        }
        seen.push(*tid);
    }
    if !seen.contains(&task.pid) {
        return Err(PlanRefusal::ThreadNotLeader {
            pid: task.pid,
            tid: task.threads[0],
        });
    }
    let mut rest: Vec<u32> = seen.into_iter().filter(|tid| *tid != task.pid).collect();
    rest.sort_unstable();
    let mut ordered = alloc::vec![task.pid];
    ordered.extend(rest);
    Ok(ordered)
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
    // Pid 0 is the kernel/idle task and pgid/sid 0 name no
    // process group or session: a pstree entry carrying them is
    // corrupt, and the plan must not record a renumbering
    // disclosure against an identity that cannot exist.
    if task.pid == 0 || task.pgid == 0 || task.sid == 0 {
        return Err(PlanRefusal::ZeroTaskId {
            pid: task.pid,
            pgid: task.pgid,
            sid: task.sid,
        });
    }
    let threads = validate_thread_set(task)?;
    if threads.len() != 1 {
        return Err(PlanRefusal::ThreadCount {
            pid: task.pid,
            got: threads.len(),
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
        RestoreStep::OpenMappedFiles,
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
        mapped_files: MappedFilePlan {
            vmas: Vec::new(),
            shared_groups: Vec::new(),
        },
        sockets: SocketPlan {
            sockets: Vec::new(),
        },
        seams: Vec::new(),
        steps,
    })
}

/// Re-check a mapped-file plan's internal consistency before it
/// is wired into a restore plan (and again in the executor, so
/// a hand-built plan cannot smuggle a different shape past it).
/// `plan_mapped_files` output always passes; this guards the
/// seam between the plan gates (#4261) and execution.
pub(crate) fn check_mapped_plan(plan: &MappedFilePlan) -> Result<(), &'static str> {
    let mut prev_end = 0u64;
    for vma in &plan.vmas {
        if vma.start >= vma.end {
            return Err("VMA start is not below its end");
        }
        if vma.start < prev_end {
            return Err("VMAs are not sorted and non-overlapping");
        }
        prev_end = vma.end;
        if vma.file_offset % 4096 != 0 {
            return Err("file VMA offset is not page-aligned");
        }
        if vma.prot & !0x7 != 0 {
            return Err("VMA prot carries bits outside PROT_READ/WRITE/EXEC");
        }
        if matches!(
            vma.backing,
            VmaBacking::AnonPrivate | VmaBacking::KernelProvided
        ) && vma.file_offset != 0
        {
            return Err("anon-private/kernel-provided VMA carries a file offset");
        }
        match vma.backing {
            VmaBacking::FilePrivate { .. } | VmaBacking::FileShared { .. } => match &vma.path {
                Some(path) if path.starts_with('/') => {}
                _ => return Err("file VMA carries no absolute path to open"),
            },
            _ => {
                if vma.path.is_some() {
                    return Err("anon/kernel-provided VMA carries a file path");
                }
            }
        }
    }
    // One file id, one path: the executor opens each distinct
    // file id once, so two paths for one id would map the wrong
    // inode for one of the VMAs.
    for (i, a) in plan.vmas.iter().enumerate() {
        let a_id = match a.backing {
            VmaBacking::FilePrivate { file_id } | VmaBacking::FileShared { file_id } => file_id,
            _ => continue,
        };
        for b in &plan.vmas[i + 1..] {
            let b_id = match b.backing {
                VmaBacking::FilePrivate { file_id } | VmaBacking::FileShared { file_id } => file_id,
                _ => continue,
            };
            if a_id == b_id
                && (a.path != b.path
                    || a.file_size != b.file_size
                    || a.file_mode != b.file_mode
                    || a.build_id != b.build_id)
            {
                return Err("one file id resolves to two different paths or identities");
            }
        }
    }
    // Shared groups must partition the shared VMAs exactly, by
    // backing identity: a shared VMA missing from its group (or
    // in two groups) would be mapped from a second object and
    // silently stop sharing.
    // Two groups with the same backing identity would open
    // the shared object twice and silently stop sharing; a
    // start listed twice in one group is the same corruption
    // in miniature (membership counting alone misses both).
    for (i, group) in plan.shared_groups.iter().enumerate() {
        if plan.shared_groups[..i]
            .iter()
            .any(|g| g.backing == group.backing)
        {
            return Err("two shared groups carry the same backing identity");
        }
        for (j, start) in group.vma_starts.iter().enumerate() {
            if group.vma_starts[..j].contains(start) {
                return Err("shared group lists one VMA start twice");
            }
        }
    }
    for group in &plan.shared_groups {
        if !matches!(
            group.backing,
            VmaBacking::FileShared { .. } | VmaBacking::AnonShared { .. }
        ) {
            return Err("shared group backing is not a shared backing");
        }
        if group.vma_starts.is_empty() {
            return Err("shared group names no VMAs");
        }
        for start in &group.vma_starts {
            match plan.vmas.iter().find(|v| v.start == *start) {
                Some(vma) if vma.backing == group.backing => {}
                _ => return Err("shared group names a VMA of another backing"),
            }
        }
    }
    for vma in &plan.vmas {
        if matches!(
            vma.backing,
            VmaBacking::FileShared { .. } | VmaBacking::AnonShared { .. }
        ) {
            let memberships = plan
                .shared_groups
                .iter()
                .filter(|g| g.backing == vma.backing && g.vma_starts.contains(&vma.start))
                .count();
            if memberships != 1 {
                return Err("shared VMA is not in exactly one shared group");
            }
        }
    }
    Ok(())
}

/// Attach the mapped-file plan (#4261) and socket plan (#4262)
/// to a slice-1 restore plan, rebuilding the step list in the
/// canonical order: fork, stdio, open mapped files, map,
/// populate, create sockets, install signals, resume.
///
/// The plans arrive already gated (`plan_mapped_files` /
/// `plan_sockets` refused ghost/external files and connected
/// TCP/unix/UDP by name); this wiring re-checks what only the
/// combination can break — a socket fd colliding with stdio or
/// another socket, and mapped-plan internal consistency — and
/// refuses before anything is executed. Socket fds are sorted
/// by fd number so step order is deterministic.
pub fn extend_with_mapped_files_and_sockets(
    mut plan: RestorePlan,
    mapped_files: MappedFilePlan,
    mut sockets: SocketPlan,
) -> PlanResult<RestorePlan> {
    check_mapped_plan(&mapped_files)
        .map_err(|what| PlanRefusal::MappedPlanInconsistent { what })?;
    sockets.sockets.sort_by_key(|s| s.fd);
    for (i, socket) in sockets.sockets.iter().enumerate() {
        if plan.stdio.iter().any(|e| e.fd == socket.fd)
            || sockets.sockets[..i].iter().any(|s| s.fd == socket.fd)
        {
            return Err(PlanRefusal::SocketFdCollision { fd: socket.fd });
        }
    }
    let mut steps = alloc::vec![RestoreStep::ForkStoppedChild];
    steps.extend(plan.stdio.iter().map(|e| RestoreStep::InstallStdio {
        fd: e.fd,
        fd_type: e.fd_type,
    }));
    steps.extend([
        RestoreStep::OpenMappedFiles,
        RestoreStep::MapVmas,
        RestoreStep::PopulatePages,
    ]);
    steps.extend(
        sockets
            .sockets
            .iter()
            .map(|s| RestoreStep::CreateSocket { fd: s.fd }),
    );
    steps.extend([RestoreStep::InstallSignals, RestoreStep::ResumeAtSavedRip]);
    plan.mapped_files = mapped_files;
    plan.sockets = sockets;
    // Replacing the sub-plans invalidates any seam ops planned
    // against the old ones; never carry stale ops forward.
    plan.seams = Vec::new();
    plan.steps = steps;
    Ok(plan)
}

/// [`extend_with_mapped_files_and_sockets`] plus seam
/// planning: ghosts pass through the plan gate here (the
/// conservative ghost refusal in `plan_mapped_files` is
/// lifted only for ghost images supplied to this wiring,
/// validated against `caller` creds — foreign-owned,
/// setuid/setgid, symlink and size-mismatched ghosts refuse
/// by name, and the recorded path appears in no operation).
/// The resulting [`RestorePlan::seams`] is the exact op list
/// the production backend executes behind
/// `open_mapped_files`/`map_vmas`/`create_socket`; the
/// executor revalidates it before forking.
pub fn extend_with_mapped_files_sockets_and_seams(
    plan: RestorePlan,
    mapped_files: MappedFilePlan,
    sockets: SocketPlan,
    ghosts: &[(u32, GhostFile)],
    caller: CallerIds,
) -> PlanResult<RestorePlan> {
    let mut plan = extend_with_mapped_files_and_sockets(plan, mapped_files, sockets)?;
    plan.seams =
        plan_restore_seams(&plan, ghosts, caller).map_err(|refusal| PlanRefusal::SeamRefused {
            what: alloc::format!("{refusal}"),
        })?;
    Ok(plan)
}
