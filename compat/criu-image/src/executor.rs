//! CRIU slice-1 executor core — all-or-nothing plan execution
//! (#4157, remainder of #4054 slice 1).
//!
//! [`crate::restore::plan_single_static`] decides *whether* an
//! image is the slice-1 shape and returns an ordered
//! [`RestorePlan`]; the mm/core and pagemap decoders validate
//! *what* would be mapped and populated. This module is the
//! sequencing contract between that plan and the OS seams
//! that do the work (fork a stopped child, install stdio,
//! open mapped files, map VMAs, populate pages, create
//! sockets, install signals, restorer blob and
//! sigreturn). The mapped-file (#4261) and socket (#4262)
//! plans are wired into the plan by
//! [`crate::restore::extend_with_mapped_files_and_sockets`]
//! and re-validated here, so a hand-built plan cannot open
//! files after mapping, create a socket on a stdio fd, or
//! split a shared group across two objects. The mapped-file
//! seams execute for real in [`crate::mapped_exec`]; the
//! production backend ([`crate::production`]) implements
//! [`RestoreBackend`] for real (fork/stdio/signals/resume)
//! without changing the
//! contract enforced here:
//!
//! - the plan is re-validated before any backend call, so a
//!   malformed plan (resume not last, a step missing or
//!   duplicated, stdio steps disagreeing with the plan's fd
//!   list) touches nothing — not even a fork;
//! - steps run strictly in plan order, each exactly once;
//! - resume is the last step and runs only after every
//!   earlier step succeeded — a partially restored child is
//!   never made runnable;
//! - any step failure after the fork kills the child exactly
//!   once and reports the failing step; a fork failure kills
//!   nothing (there is no child to kill). No partial tree is
//!   ever left running, which is the #4054 validation rule
//!   this slice exists to make structural rather than
//!   per-call-site.
//!
//! Refusals by name (GPU/device fds, io_uring rings, BPF
//! maps, connected TCP) stay upstream in the plan gate: by
//! the time a plan reaches the executor those images have
//! already refused, and the executor has no path that could
//! resurrect them.

extern crate alloc;

use core::fmt;

use crate::mapped_files::VmaBacking;
use crate::restore::{check_mapped_plan, RestorePlan, RestoreStep};
use crate::restore_seams::SeamOp;
use crate::sockets::PlannedSocket;
use crate::FdType;

/// The OS seams a slice-1 restore needs, in plan order. The
/// production backend forks a stopped child
/// with the caller's own creds, recreates stdio, maps the
/// validated VMAs, populates the validated pages, installs
/// signal state, and finally hands the child to the restorer
/// blob, which installs regs/TLS/FPU and `sigreturn`s into
/// the checkpointed RIP. `kill_child` must reap the stopped
/// child; it is called at most once, and only after a
/// successful fork.
pub trait RestoreBackend {
    type Error;

    fn fork_stopped_child(&mut self, plan: &RestorePlan) -> Result<(), Self::Error>;
    fn install_stdio(&mut self, fd: u32, fd_type: FdType) -> Result<(), Self::Error>;
    /// Open each distinct file id in `plan.mapped_files` once
    /// and create each anon-shared object once, holding them
    /// for `map_vmas`. Temporary fds must not clobber any
    /// restored fd (stdio or a planned socket fd); they are
    /// closed after mapping. A file that has been replaced or
    /// truncated since the dump must fail here, never map the
    /// wrong inode silently.
    fn open_mapped_files(&mut self, plan: &RestorePlan) -> Result<(), Self::Error>;
    fn map_vmas(&mut self, plan: &RestorePlan) -> Result<(), Self::Error>;
    fn populate_pages(&mut self, plan: &RestorePlan) -> Result<(), Self::Error>;
    /// Recreate one planned socket at its exact fd: bind (and
    /// listen, for listeners) per its kind, then apply the
    /// recorded shutdown. Connected sockets never reach here.
    fn create_socket(&mut self, socket: &PlannedSocket) -> Result<(), Self::Error>;
    fn install_signals(&mut self, plan: &RestorePlan) -> Result<(), Self::Error>;
    fn resume_at_saved_rip(&mut self, plan: &RestorePlan) -> Result<(), Self::Error>;
    fn kill_child(&mut self);
}

/// Why a plan was refused before execution. A plan produced
/// by `plan_single_static` never triggers these; they exist
/// so a hand-built or future multi-slice plan cannot smuggle
/// a different execution shape past the executor.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MalformedPlan {
    /// No steps at all.
    Empty,
    /// First step is not the fork.
    NoForkFirst,
    /// Last step is not the resume, or resume appears
    /// anywhere else as well.
    ResumeNotLastOnly,
    /// A required middle step is missing, duplicated, or
    /// out of order (named).
    MiddleSteps(&'static str),
    /// `InstallStdio` steps do not match the plan's stdio
    /// list exactly (fd, type, and order).
    StdioMismatch,
    /// `CreateSocket` steps do not match the plan's socket
    /// list exactly (fd and order).
    SocketMismatch,
    /// A socket fd collides with a stdio fd or another socket.
    FdCollision { fd: u32 },
    /// The mapped-file plan is internally inconsistent.
    MappedPlan(&'static str),
    /// The plan claims PID preservation (slice 3) or carries
    /// no image pid at all: slice 1 renumbers, and the plan
    /// must disclose that rather than promise the image pid.
    PidClaim(&'static str),
    /// The seam op list disagrees with the mapped-file /
    /// socket plans it claims to execute (ghost opened by
    /// path, shared identity opened twice, temp fd clobbering
    /// a restored fd, map/socket order drift).
    SeamMismatch(&'static str),
}

impl fmt::Display for MalformedPlan {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Empty => write!(f, "restore plan has no steps"),
            Self::NoForkFirst => write!(f, "restore plan does not fork first"),
            Self::ResumeNotLastOnly => {
                write!(f, "resume must be the last step and appear once")
            }
            Self::MiddleSteps(what) => write!(f, "restore plan middle steps: {what}"),
            Self::StdioMismatch => {
                write!(f, "stdio steps disagree with the plan fd list")
            }
            Self::SocketMismatch => {
                write!(f, "socket steps disagree with the plan socket list")
            }
            Self::FdCollision { fd } => {
                write!(
                    f,
                    "fd {fd} collides with another restored fd or is not restorable stdio"
                )
            }
            Self::MappedPlan(what) => {
                write!(f, "mapped-file plan is inconsistent: {what}")
            }
            Self::PidClaim(what) => {
                write!(f, "restore plan pid claim: {what}")
            }
            Self::SeamMismatch(what) => {
                write!(f, "restore seam plan mismatch: {what}")
            }
        }
    }
}

/// Execution failure: either the plan was malformed (nothing
/// was touched) or a named step failed (the child, if
/// forked, has already been killed).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ExecError<E> {
    Malformed(MalformedPlan),
    Step { step: RestoreStep, source: E },
}

impl<E: fmt::Display> fmt::Display for ExecError<E> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Malformed(m) => write!(f, "malformed restore plan: {m}"),
            Self::Step { step, source } => {
                write!(f, "restore step {step:?} failed: {source}")
            }
        }
    }
}

fn validate(plan: &RestorePlan) -> Result<(), MalformedPlan> {
    // Slice 1 renumbers (PID preservation is slice 3): a
    // hand-built plan that does not disclose renumbering, or
    // that names no image pid, must not reach a backend that
    // might promise the checkpointed pid to the resumed task.
    if plan.image_pid == 0 {
        return Err(MalformedPlan::PidClaim("image pid is zero"));
    }
    if !plan.pid_renumbered {
        return Err(MalformedPlan::PidClaim(
            "pid preservation is slice 3; slice 1 renumbers",
        ));
    }
    let steps = &plan.steps;
    if steps.is_empty() {
        return Err(MalformedPlan::Empty);
    }
    if steps.first() != Some(&RestoreStep::ForkStoppedChild) {
        return Err(MalformedPlan::NoForkFirst);
    }
    if steps.last() != Some(&RestoreStep::ResumeAtSavedRip)
        || steps
            .iter()
            .filter(|s| **s == RestoreStep::ResumeAtSavedRip)
            .count()
            != 1
    {
        return Err(MalformedPlan::ResumeNotLastOnly);
    }
    // Stdio is slice-1 shape, revalidated like the socket list:
    // a hand-built plan must not install a duplicate fd, an fd
    // beyond stdio, or a type the plan gate would have refused
    // (pipe/socket/epoll stdio is a later slice) — the backend
    // would otherwise recreate a different fd table than the
    // image recorded.
    for (i, entry) in plan.stdio.iter().enumerate() {
        if entry.fd > 2
            || !matches!(entry.fd_type, FdType::Reg | FdType::Tty)
            || plan.stdio[..i].iter().any(|e| e.fd == entry.fd)
        {
            return Err(MalformedPlan::FdCollision { fd: entry.fd });
        }
    }
    check_mapped_plan(&plan.mapped_files).map_err(MalformedPlan::MappedPlan)?;
    validate_seams(plan)?;
    for (i, socket) in plan.sockets.sockets.iter().enumerate() {
        if plan.stdio.iter().any(|e| e.fd == socket.fd)
            || plan.sockets.sockets[..i].iter().any(|s| s.fd == socket.fd)
        {
            return Err(MalformedPlan::FdCollision { fd: socket.fd });
        }
    }
    // Middle: InstallStdio* (exactly the plan's stdio list),
    // then OpenMappedFiles, MapVmas, PopulatePages, each once,
    // then CreateSocket* (exactly the plan's socket list),
    // then InstallSignals. Mapped files open before mapping;
    // sockets are created after population, as late as
    // possible before signals/resume.
    let middle = &steps[1..steps.len() - 1];
    let mut rest = middle.iter();
    for entry in &plan.stdio {
        match rest.next() {
            Some(RestoreStep::InstallStdio { fd, fd_type })
                if *fd == entry.fd && *fd_type == entry.fd_type => {}
            _ => return Err(MalformedPlan::StdioMismatch),
        }
    }
    for want in [
        RestoreStep::OpenMappedFiles,
        RestoreStep::MapVmas,
        RestoreStep::PopulatePages,
    ] {
        if rest.next() != Some(&want) {
            return Err(MalformedPlan::MiddleSteps(
                "want InstallStdio*, OpenMappedFiles, MapVmas, PopulatePages, \
                 CreateSocket*, InstallSignals",
            ));
        }
    }
    for socket in &plan.sockets.sockets {
        match rest.next() {
            Some(RestoreStep::CreateSocket { fd }) if *fd == socket.fd => {}
            _ => return Err(MalformedPlan::SocketMismatch),
        }
    }
    if rest.next() != Some(&RestoreStep::InstallSignals) || rest.next().is_some() {
        return Err(MalformedPlan::MiddleSteps(
            "want InstallStdio*, OpenMappedFiles, MapVmas, PopulatePages, \
             CreateSocket*, InstallSignals",
        ));
    }
    Ok(())
}

/// Revalidate a non-empty seam op list against the plans it
/// executes. Empty means the legacy wiring ran (no seam plan
/// attached) and is accepted for compatibility; a present
/// list must be exact: one temp fd per file/anon identity,
/// disjoint from every restored fd, ghost files created
/// unlinked (never opened by their recorded path) with the
/// payload write immediately following, every VMA mapped
/// exactly once in plan order from its identity's temp fd,
/// temp closes in reverse allocation order after the maps,
/// then socket creates in fd order naming exactly the
/// planned sockets.
pub(crate) fn validate_seams(plan: &RestorePlan) -> Result<(), MalformedPlan> {
    if plan.seams.is_empty() {
        return Ok(());
    }
    let bad = MalformedPlan::SeamMismatch;
    let restored: alloc::vec::Vec<u32> = plan
        .stdio
        .iter()
        .map(|e| e.fd)
        .chain(plan.sockets.sockets.iter().map(|s| s.fd))
        .collect();
    let mut allocated: alloc::vec::Vec<u32> = alloc::vec::Vec::new();
    let mut file_temps: alloc::vec::Vec<(u32, u32)> = alloc::vec::Vec::new();
    let mut anon_temps: alloc::vec::Vec<(u64, u32)> = alloc::vec::Vec::new();
    let mut ghost_ids: alloc::vec::Vec<u32> = alloc::vec::Vec::new();
    let mut maps = 0usize;
    let mut closes: alloc::vec::Vec<u32> = alloc::vec::Vec::new();
    let mut socket_creates: alloc::vec::Vec<u32> = alloc::vec::Vec::new();
    let mut phase = 0u8; // 0 opens, 1 maps, 2 closes, 3 sockets
    for (i, op) in plan.seams.iter().enumerate() {
        match op {
            SeamOp::CreateUnlinkedGhost {
                file_id,
                temp_fd,
                mode,
                size,
            } => {
                if phase != 0 || mode & 0o6000 != 0 {
                    return Err(bad("ghost creation out of order or setid"));
                }
                if file_temps.iter().any(|(id, _)| id == file_id)
                    || restored.contains(temp_fd)
                    || allocated.contains(temp_fd)
                {
                    return Err(bad("ghost identity or temp fd reused"));
                }
                match plan.seams.get(i + 1) {
                    Some(SeamOp::WriteGhostPayload {
                        file_id: wid,
                        temp_fd: wfd,
                        bytes,
                    }) if wid == file_id && wfd == temp_fd && bytes == size => {}
                    _ => return Err(bad("ghost payload write does not follow creation")),
                }
                allocated.push(*temp_fd);
                file_temps.push((*file_id, *temp_fd));
                ghost_ids.push(*file_id);
            }
            SeamOp::WriteGhostPayload {
                file_id, temp_fd, ..
            } => {
                let follows_create = i > 0
                    && matches!(
                        &plan.seams[i - 1],
                        SeamOp::CreateUnlinkedGhost {
                            file_id: cid,
                            temp_fd: cfd,
                            ..
                        } if cid == file_id && cfd == temp_fd
                    );
                if phase != 0 || !follows_create {
                    return Err(bad("ghost payload write without its creation"));
                }
            }
            SeamOp::OpenMappedFile {
                file_id,
                temp_fd,
                path,
                ..
            } => {
                if phase != 0 || ghost_ids.contains(file_id) {
                    return Err(bad("mapped file opened out of order or ghost by path"));
                }
                if file_temps.iter().any(|(id, _)| id == file_id)
                    || restored.contains(temp_fd)
                    || allocated.contains(temp_fd)
                {
                    return Err(bad("file identity opened twice or temp fd reused"));
                }
                let named = plan.mapped_files.vmas.iter().any(|v| {
                    matches!(v.backing, VmaBacking::FilePrivate { file_id: id } | VmaBacking::FileShared { file_id: id } if id == *file_id)
                        && v.path.as_deref() == Some(path.as_str())
                });
                if !named {
                    return Err(bad("open names no VMA path for its file id"));
                }
                allocated.push(*temp_fd);
                file_temps.push((*file_id, *temp_fd));
            }
            SeamOp::CreateAnonShared { shmid, temp_fd, .. } => {
                if phase != 0
                    || anon_temps.iter().any(|(id, _)| id == shmid)
                    || restored.contains(temp_fd)
                    || allocated.contains(temp_fd)
                {
                    return Err(bad("anon-shared identity or temp fd reused"));
                }
                allocated.push(*temp_fd);
                anon_temps.push((*shmid, *temp_fd));
            }
            SeamOp::MapVma {
                start,
                end,
                backing,
                temp_fd,
                file_offset,
            } => {
                if phase > 1 {
                    return Err(bad("VMA map after temp close or socket create"));
                }
                phase = 1;
                let vma = plan
                    .mapped_files
                    .vmas
                    .get(maps)
                    .ok_or(bad("more seam maps than planned VMAs"))?;
                if vma.start != *start
                    || vma.end != *end
                    || vma.backing != *backing
                    || vma.file_offset != *file_offset
                {
                    return Err(bad("seam map disagrees with planned VMA"));
                }
                let want = match backing {
                    VmaBacking::FilePrivate { file_id } | VmaBacking::FileShared { file_id } => {
                        file_temps
                            .iter()
                            .find(|(id, _)| id == file_id)
                            .map(|(_, fd)| *fd)
                    }
                    VmaBacking::AnonShared { shmid } => anon_temps
                        .iter()
                        .find(|(id, _)| id == shmid)
                        .map(|(_, fd)| *fd),
                    VmaBacking::AnonPrivate | VmaBacking::KernelProvided => None,
                };
                if *temp_fd != want {
                    return Err(bad("seam map temp fd is not its identity's fd"));
                }
                maps += 1;
            }
            SeamOp::CloseTemp { temp_fd } => {
                if phase > 2 {
                    return Err(bad("temp close after socket create"));
                }
                phase = 2;
                closes.push(*temp_fd);
            }
            SeamOp::SocketCreate { fd, .. } => {
                phase = 3;
                socket_creates.push(*fd);
            }
            SeamOp::SocketBind { fd }
            | SeamOp::SocketListen { fd, .. }
            | SeamOp::SocketShutdown { fd, .. } => {
                if phase != 3 || socket_creates.last() != Some(fd) {
                    return Err(bad("socket op without its create"));
                }
            }
        }
    }
    if maps != plan.mapped_files.vmas.len() {
        return Err(bad("seam maps do not cover every planned VMA"));
    }
    let want_closes: alloc::vec::Vec<u32> = allocated.iter().rev().copied().collect();
    if closes != want_closes {
        return Err(bad("temp closes are not reverse allocation order"));
    }
    let mut want_sockets: alloc::vec::Vec<u32> =
        plan.sockets.sockets.iter().map(|s| s.fd).collect();
    want_sockets.sort_unstable();
    if socket_creates != want_sockets {
        return Err(bad("socket creates do not name the planned sockets"));
    }
    Ok(())
}

/// Audit record of one execution: which steps completed, in
/// order, and how the child ended. The all-or-nothing contract
/// is only as good as its evidence — a caller (or a fixture)
/// can assert from the journal that resume never ran on a
/// partial restore and that a failed run killed exactly the
/// child it forked, instead of trusting the error alone.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExecJournal {
    /// Steps that completed, in execution order. On failure
    /// this is the strict prefix before the failing step.
    pub completed: alloc::vec::Vec<RestoreStep>,
    /// The step that failed, when one did.
    pub failed_step: Option<RestoreStep>,
    /// `kill_child` was called (exactly once, only after a
    /// successful fork and a later failure).
    pub killed: bool,
    /// Resume completed: the child is runnable. Never true
    /// together with `killed` or a failed step.
    pub resumed: bool,
    /// Seam operations the validated plan carries (ghost
    /// materialisation, shared opens, maps, socket order).
    /// Zero on a malformed plan: nothing was validated, so
    /// no seam count is claimed.
    pub seam_ops: usize,
}

impl ExecJournal {
    /// The journal a malformed plan produces: nothing ran,
    /// nothing was forked, nothing was killed.
    pub fn untouched() -> Self {
        Self {
            completed: alloc::vec::Vec::new(),
            failed_step: None,
            killed: false,
            resumed: false,
            seam_ops: 0,
        }
    }

    /// Structural invariants every journal must satisfy,
    /// whatever the backend did: resume implies no failure
    /// and no kill; a kill implies a fork completed and a
    /// step failed; completed steps are a prefix-shaped
    /// sequence starting with the fork when non-empty.
    pub fn invariants_hold(&self) -> bool {
        if self.resumed && (self.killed || self.failed_step.is_some()) {
            return false;
        }
        if self.killed
            && (self.failed_step.is_none()
                || self.completed.first() != Some(&RestoreStep::ForkStoppedChild))
        {
            return false;
        }
        if self.completed.contains(&RestoreStep::ResumeAtSavedRip) != self.resumed {
            return false;
        }
        true
    }
}

/// Execute a slice-1 plan against `backend`, all-or-nothing
/// per the module contract, returning the [`ExecJournal`]
/// alongside the result. The journal is produced on every
/// path — malformed (untouched), step failure (prefix +
/// failed step + kill record), and success (full sequence,
/// resumed).
pub fn execute_journaled<B: RestoreBackend>(
    plan: &RestorePlan,
    backend: &mut B,
) -> (ExecJournal, Result<(), ExecError<B::Error>>) {
    if let Err(malformed) = validate(plan) {
        return (
            ExecJournal::untouched(),
            Err(ExecError::Malformed(malformed)),
        );
    }
    let mut journal = ExecJournal::untouched();
    journal.seam_ops = plan.seams.len();
    let mut forked = false;
    for step in &plan.steps {
        let result = match step {
            RestoreStep::ForkStoppedChild => backend.fork_stopped_child(plan),
            RestoreStep::InstallStdio { fd, fd_type } => backend.install_stdio(*fd, *fd_type),
            RestoreStep::OpenMappedFiles => backend.open_mapped_files(plan),
            RestoreStep::MapVmas => backend.map_vmas(plan),
            RestoreStep::PopulatePages => backend.populate_pages(plan),
            RestoreStep::CreateSocket { fd } => {
                // `validate` proved a planned socket exists for
                // every CreateSocket step, in order.
                match plan.sockets.sockets.iter().find(|s| s.fd == *fd) {
                    Some(socket) => backend.create_socket(socket),
                    None => unreachable!("validated socket step has no planned socket"),
                }
            }
            RestoreStep::InstallSignals => backend.install_signals(plan),
            RestoreStep::ResumeAtSavedRip => backend.resume_at_saved_rip(plan),
        };
        match result {
            Ok(()) => {
                if *step == RestoreStep::ForkStoppedChild {
                    forked = true;
                }
                if *step == RestoreStep::ResumeAtSavedRip {
                    journal.resumed = true;
                }
                journal.completed.push(step.clone());
            }
            Err(source) => {
                journal.failed_step = Some(step.clone());
                if forked {
                    backend.kill_child();
                    journal.killed = true;
                }
                return (
                    journal,
                    Err(ExecError::Step {
                        step: step.clone(),
                        source,
                    }),
                );
            }
        }
    }
    (journal, Ok(()))
}

/// Execute a slice-1 plan against `backend`, all-or-nothing
/// per the module contract.
pub fn execute<B: RestoreBackend>(
    plan: &RestorePlan,
    backend: &mut B,
) -> Result<(), ExecError<B::Error>> {
    execute_journaled(plan, backend).1
}

/// A backend that performs nothing: every seam succeeds and
/// records its step name. Running a plan through
/// [`execute_journaled`] with this backend is the dry run —
/// it proves the plan is executable-shaped (validation,
/// ordering, fd agreement) and produces the journal a real
/// run must match step-for-step, without forking a child or
/// touching an fd. It is not a restore and must never be
/// reported as one: `resumed` in a dry-run journal means
/// "resume would run here", which is why the type is named
/// for what it is.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct DryRunBackend {
    /// Seam names in call order.
    pub calls: alloc::vec::Vec<&'static str>,
    /// Times `kill_child` was called (always 0 on a dry run
    /// that reaches this backend through the executor, since
    /// no seam fails; kept so a journal mismatch is visible).
    pub kills: usize,
}

impl RestoreBackend for DryRunBackend {
    type Error = core::convert::Infallible;

    fn fork_stopped_child(&mut self, _: &RestorePlan) -> Result<(), Self::Error> {
        self.calls.push("fork");
        Ok(())
    }
    fn install_stdio(&mut self, _: u32, _: FdType) -> Result<(), Self::Error> {
        self.calls.push("stdio");
        Ok(())
    }
    fn open_mapped_files(&mut self, _: &RestorePlan) -> Result<(), Self::Error> {
        self.calls.push("open");
        Ok(())
    }
    fn map_vmas(&mut self, _: &RestorePlan) -> Result<(), Self::Error> {
        self.calls.push("map");
        Ok(())
    }
    fn populate_pages(&mut self, _: &RestorePlan) -> Result<(), Self::Error> {
        self.calls.push("populate");
        Ok(())
    }
    fn create_socket(&mut self, _: &PlannedSocket) -> Result<(), Self::Error> {
        self.calls.push("socket");
        Ok(())
    }
    fn install_signals(&mut self, _: &RestorePlan) -> Result<(), Self::Error> {
        self.calls.push("signals");
        Ok(())
    }
    fn resume_at_saved_rip(&mut self, _: &RestorePlan) -> Result<(), Self::Error> {
        self.calls.push("resume");
        Ok(())
    }
    fn kill_child(&mut self) {
        self.kills += 1;
    }
}

/// Dry-run `plan`: validate and sequence it against
/// [`DryRunBackend`], returning the journal. A malformed plan
/// yields the untouched journal and the named refusal.
pub fn dry_run(
    plan: &RestorePlan,
) -> (
    ExecJournal,
    Result<(), ExecError<core::convert::Infallible>>,
) {
    let mut backend = DryRunBackend::default();
    execute_journaled(plan, &mut backend)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::FdinfoEntry;
    use alloc::vec;
    use alloc::vec::Vec;

    fn plan() -> RestorePlan {
        RestorePlan {
            image_pid: 4242,
            image_pgid: 4242,
            image_sid: 4242,
            pid_renumbered: true,
            stdio: vec![
                FdinfoEntry {
                    id: 1,
                    flags: 0,
                    fd_type: FdType::Tty,
                    fd: 0,
                },
                FdinfoEntry {
                    id: 2,
                    flags: 0,
                    fd_type: FdType::Reg,
                    fd: 1,
                },
            ],
            mapped_files: crate::mapped_files::MappedFilePlan {
                vmas: Vec::new(),
                shared_groups: Vec::new(),
            },
            sockets: crate::sockets::SocketPlan {
                sockets: Vec::new(),
            },
            seams: Vec::new(),
            steps: vec![
                RestoreStep::ForkStoppedChild,
                RestoreStep::InstallStdio {
                    fd: 0,
                    fd_type: FdType::Tty,
                },
                RestoreStep::InstallStdio {
                    fd: 1,
                    fd_type: FdType::Reg,
                },
                RestoreStep::OpenMappedFiles,
                RestoreStep::MapVmas,
                RestoreStep::PopulatePages,
                RestoreStep::InstallSignals,
                RestoreStep::ResumeAtSavedRip,
            ],
        }
    }

    #[derive(Default)]
    struct Fake {
        calls: Vec<&'static str>,
        fail_at: Option<usize>,
        kills: usize,
    }

    impl Fake {
        fn record(&mut self, name: &'static str) -> Result<(), &'static str> {
            let index = self.calls.len();
            self.calls.push(name);
            if self.fail_at == Some(index) {
                Err("injected failure")
            } else {
                Ok(())
            }
        }
    }

    impl RestoreBackend for Fake {
        type Error = &'static str;
        fn fork_stopped_child(&mut self, _: &RestorePlan) -> Result<(), Self::Error> {
            self.record("fork")
        }
        fn install_stdio(&mut self, _: u32, _: FdType) -> Result<(), Self::Error> {
            self.record("stdio")
        }
        fn open_mapped_files(&mut self, _: &RestorePlan) -> Result<(), Self::Error> {
            self.record("open")
        }
        fn map_vmas(&mut self, _: &RestorePlan) -> Result<(), Self::Error> {
            self.record("map")
        }
        fn create_socket(&mut self, _: &PlannedSocket) -> Result<(), Self::Error> {
            self.record("socket")
        }
        fn populate_pages(&mut self, _: &RestorePlan) -> Result<(), Self::Error> {
            self.record("populate")
        }
        fn install_signals(&mut self, _: &RestorePlan) -> Result<(), Self::Error> {
            self.record("signals")
        }
        fn resume_at_saved_rip(&mut self, _: &RestorePlan) -> Result<(), Self::Error> {
            self.record("resume")
        }
        fn kill_child(&mut self) {
            self.kills += 1;
        }
    }

    #[test]
    fn success_runs_every_step_once_in_order_and_never_kills() {
        let mut fake = Fake::default();
        execute(&plan(), &mut fake).unwrap();
        assert_eq!(
            fake.calls,
            ["fork", "stdio", "stdio", "open", "map", "populate", "signals", "resume"]
        );
        assert_eq!(fake.kills, 0);
    }

    #[test]
    fn failure_at_any_step_kills_exactly_once_except_fork() {
        let plan = plan();
        for fail_at in 0..plan.steps.len() {
            let mut fake = Fake {
                fail_at: Some(fail_at),
                ..Fake::default()
            };
            let err = execute(&plan, &mut fake).unwrap_err();
            assert_eq!(
                err,
                ExecError::Step {
                    step: plan.steps[fail_at].clone(),
                    source: "injected failure",
                },
                "fail_at {fail_at}"
            );
            assert_eq!(fake.calls.len(), fail_at + 1, "fail_at {fail_at}");
            // Fork failure: no child exists. Every later
            // failure, resume included: kill exactly once,
            // and resume never runs after an earlier failure.
            assert_eq!(fake.kills, usize::from(fail_at > 0), "fail_at {fail_at}");
            if fail_at < plan.steps.len() - 1 {
                assert!(!fake.calls.contains(&"resume"), "fail_at {fail_at}");
            }
        }
    }

    #[test]
    fn malformed_plans_touch_nothing() {
        let mut cases: Vec<RestorePlan> = Vec::new();
        let mut p = plan();
        p.steps.clear();
        cases.push(p);
        let mut p = plan();
        p.steps.remove(0);
        cases.push(p);
        let mut p = plan();
        p.steps.pop(); // no resume
        cases.push(p);
        let mut p = plan();
        p.steps.swap(3, 7); // resume in the middle
        cases.push(p);
        let mut p = plan();
        p.steps.insert(5, RestoreStep::MapVmas); // duplicated step
        cases.push(p);
        let mut p = plan();
        p.steps.remove(5); // PopulatePages missing
        cases.push(p);
        let mut p = plan();
        p.stdio.pop(); // stdio steps disagree with fd list
        cases.push(p);
        let mut p = plan();
        p.pid_renumbered = false; // claims slice-3 PID preservation
        cases.push(p);
        let mut p = plan();
        p.image_pid = 0; // no image pid to disclose
        cases.push(p);
        let mut p = plan();
        p.stdio[1].fd = 0; // duplicate stdio fd
        p.steps[2] = RestoreStep::InstallStdio {
            fd: 0,
            fd_type: FdType::Reg,
        };
        cases.push(p);
        let mut p = plan();
        p.stdio[1].fd = 7; // beyond stdio
        p.steps[2] = RestoreStep::InstallStdio {
            fd: 7,
            fd_type: FdType::Reg,
        };
        cases.push(p);
        let mut p = plan();
        p.stdio[1].fd_type = FdType::Pipe; // type slice 1 refuses
        p.steps[2] = RestoreStep::InstallStdio {
            fd: 1,
            fd_type: FdType::Pipe,
        };
        cases.push(p);
        for case in &cases {
            let mut fake = Fake::default();
            assert!(
                matches!(execute(case, &mut fake), Err(ExecError::Malformed(_))),
                "{case:?}"
            );
            assert!(fake.calls.is_empty(), "{case:?}");
            assert_eq!(fake.kills, 0, "{case:?}");
        }
    }
    #[test]
    fn journal_records_prefix_failure_and_kill() {
        let plan = plan();
        // Fail at populate (index 5): prefix is fork..map,
        // failed step named, killed, never resumed.
        let mut fake = Fake {
            fail_at: Some(5),
            ..Fake::default()
        };
        let (journal, result) = execute_journaled(&plan, &mut fake);
        assert!(result.is_err());
        assert_eq!(journal.completed.len(), 5);
        assert_eq!(journal.failed_step, Some(RestoreStep::PopulatePages));
        assert!(journal.killed);
        assert!(!journal.resumed);
        assert!(journal.invariants_hold());
        assert_eq!(fake.kills, 1);
        // Fork failure: no kill, empty prefix.
        let mut fake = Fake {
            fail_at: Some(0),
            ..Fake::default()
        };
        let (journal, _) = execute_journaled(&plan, &mut fake);
        assert!(journal.completed.is_empty());
        assert!(!journal.killed);
        assert!(journal.invariants_hold());
    }

    #[test]
    fn dry_run_proves_shape_without_forking() {
        let plan = plan();
        let (journal, result) = dry_run(&plan);
        assert!(result.is_ok());
        assert_eq!(journal.completed, plan.steps);
        assert!(journal.resumed);
        assert!(!journal.killed);
        assert!(journal.invariants_hold());
        // Malformed plan: untouched journal, named refusal.
        let mut bad = plan.clone();
        bad.steps.pop();
        let (journal, result) = dry_run(&bad);
        assert!(matches!(
            result,
            Err(ExecError::Malformed(MalformedPlan::ResumeNotLastOnly))
        ));
        assert_eq!(journal, ExecJournal::untouched());
    }
}
