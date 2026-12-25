// SPDX-License-Identifier: MIT OR Apache-2.0
//! CRIU mapped-file execution — the production seam backend
//! for #4261 (remainder of #4054/#4157).
//!
//! The plan gate ([`crate::mapped_files`]), seam planner
//! ([`crate::restore_seams`]) and executor sequencing
//! ([`crate::executor`]) decide *whether* and *in what order*
//! mapped files restore. This module does the work those
//! layers planned, behind the [`MappedFileOs`] trait so the
//! contract is testable without an OS and the OS binding is
//! one small auditable surface:
//!
//! - **One open per identity.** Every distinct file id /
//!   anon-shared shmid is opened/created exactly once, at the
//!   planner-allocated temp fd (which is disjoint from every
//!   restored fd and must be free — an occupied temp fd is an
//!   error, never clobbered), and every VMA of a shared group
//!   maps from that one description, so `MAP_SHARED` VMAs
//!   genuinely share pages.
//! - **Identity verified before mapping.** A reopened file
//!   must be a regular file whose size and mode match the
//!   recorded reg-file identity when the image carries them,
//!   and must cover every mapping window into it. A replaced
//!   or truncated file refuses here, before any VMA maps it —
//!   never a silent map of the wrong inode.
//! - **Ghosts materialise unlinked.** Deleted-but-open files
//!   are recreated as unlinked regular files (memfd shape),
//!   payload written and size/mode verified; the recorded
//!   path appears in no operation and is never reopened.
//! - **Population by disposition.** Present pages land per
//!   [`crate::mapped_files::classify_population_runs`]:
//!   anon copy, file-private COW overlay (never into the
//!   file), file-shared write-through followed by a sync of
//!   the shared range (visible to every mapper, reaching
//!   writeback; never a private copy). VMAs are mapped
//!   writable only long enough to populate, then protected
//!   back to the recorded `PROT_*` bits.
//! - **All-or-nothing.** Any failure unmaps every VMA this
//!   execution mapped (reverse order) and closes every temp
//!   fd it still holds. The journal records what completed
//!   so a caller can assert the unwind, not trust it.
//!
//! Socket seam operations in the plan are not this module's
//! area: they are validated with the rest of the seam list
//! and left untouched here; [`crate::socket_exec`] executes
//! them. Connected TCP, io_uring, BPF and
//! GPU/device fds refuse by name upstream and again here for
//! stdio, and have no operation in this module. The #4157
//! production backend ([`crate::production`]) drives this
//! executor's three phases for its `OpenMappedFiles` /
//! `MapVmas` / `PopulatePages` steps inside the forked
//! child, so the phases are separate entry points over one
//! prepared state rather than one opaque call.
//!
//! [`LinuxMappedFileOs`] is the Linux-ABI binding (raw
//! x86_64 syscalls, no libc): the restorer runs as a
//! Linux-ABI process, on NARF after kexec or on a Linux host
//! for fixtures. `MAP_FIXED_NOREPLACE` is used so a mapping
//! can never silently clobber an existing VMA in the target
//! address space.

extern crate alloc;

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;

use crate::executor::validate_seams;
use crate::mapped_files::{
    classify_population_runs, GhostFile, RunDispositionKind, VmaBacking, PAGE_SIZE,
};
use crate::mm_core::{PROT_EXEC, PROT_READ, PROT_WRITE};
use crate::pagemap::PopulationPlan;
use crate::restore::{check_mapped_plan, RestorePlan};
use crate::restore_seams::{refuse_seam_fd, SeamOp};
use crate::Refusal;

const S_IFMT: u32 = 0o170_000;
const S_IFREG: u32 = 0o100_000;
/// `MAP_HUGETLB`: huge-page VMAs need a huge-page object at
/// the recorded size; mapping them as base pages would
/// silently change fault/alignment semantics, so they refuse
/// by name here (the mm decoder already names the bit).
const MAP_HUGETLB: u32 = 0x4_0000;
/// `MAP_*` bits this executor understands (x86_64): the same
/// set the mm decoder admits. Anything else refuses rather
/// than being dropped at map time.
const MAP_KNOWN: u32 = 0x01 // MAP_SHARED
    | 0x02 // MAP_PRIVATE
    | 0x10 // MAP_FIXED (recorded; executor maps fixed regardless)
    | 0x20 // MAP_ANONYMOUS
    | 0x100 // MAP_GROWSDOWN
    | 0x800 // MAP_DENYWRITE (legacy, ignored by the kernel)
    | 0x1000 // MAP_EXECUTABLE (legacy, ignored)
    | 0x2000 // MAP_LOCKED
    | 0x4000 // MAP_NORESERVE
    | 0x8000 // MAP_POPULATE (population is explicit here)
    | 0x1_0000 // MAP_NONBLOCK (only meaningful with POPULATE)
    | 0x2_0000 // MAP_STACK
    | MAP_HUGETLB;

/// Identity of an opened file, as the OS reports it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OpenFileIdentity {
    pub size: u64,
    /// Full `st_mode`, file-type bits included.
    pub mode: u32,
    pub ino: u64,
    pub dev: u64,
}

/// The OS operations mapped-file execution needs. Every
/// `want_fd` is a planner-allocated temp fd: implementations
/// must place the new description at exactly that number and
/// fail if it is occupied, never clobber an existing fd.
pub trait MappedFileOs {
    type Error: fmt::Display;

    /// Open `path` once for every VMA naming it. `write` is
    /// set when a shared mapping of it must be writable
    /// (recorded `PROT_WRITE` or a write-through run).
    fn open_mapped(&mut self, path: &str, write: bool, want_fd: u32) -> Result<(), Self::Error>;
    /// Create an unlinked regular file (ghost/anon object)
    /// with permission bits `mode & 0o777`.
    fn create_unlinked(&mut self, mode: u32, want_fd: u32) -> Result<(), Self::Error>;
    /// Set the size of an unlinked object (anon-shared
    /// sizing; ghost payload writes set the size themselves).
    fn truncate(&mut self, fd: u32, len: u64) -> Result<(), Self::Error>;
    fn write_all_at(&mut self, fd: u32, offset: u64, bytes: &[u8]) -> Result<(), Self::Error>;
    /// Read up to `buf.len()` bytes at `offset`; returns the
    /// count read (short at EOF). Used for build-id identity
    /// verification of the reopened file.
    fn read_at(&mut self, fd: u32, offset: u64, buf: &mut [u8]) -> Result<usize, Self::Error>;
    fn identity(&mut self, fd: u32) -> Result<OpenFileIdentity, Self::Error>;
    /// Map `[addr, addr+len)` fixed, failing if any part is
    /// already mapped (never clobber). `fd` is `None` for
    /// anon-private. `flags` carries the recorded `MAP_*`
    /// bits the implementation should honour.
    #[allow(clippy::too_many_arguments)]
    fn map_fixed(
        &mut self,
        addr: u64,
        len: u64,
        prot: u32,
        shared: bool,
        flags: u32,
        fd: Option<u32>,
        offset: u64,
    ) -> Result<(), Self::Error>;
    fn protect(&mut self, addr: u64, len: u64, prot: u32) -> Result<(), Self::Error>;
    /// Copy `bytes` into the (currently writable) mapping at
    /// `addr`.
    fn copy_in(&mut self, addr: u64, bytes: &[u8]) -> Result<(), Self::Error>;
    /// Sync a shared range so write-through pages reach the
    /// file (and every other mapper) before resume.
    fn sync_shared(&mut self, addr: u64, len: u64) -> Result<(), Self::Error>;
    fn unmap(&mut self, addr: u64, len: u64);
    fn close(&mut self, fd: u32);
}

/// Why mapped-file execution failed: a named refusal decided
/// before (or without) touching the OS, or a named OS
/// operation that failed (after unwinding).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MappedExecError<E> {
    Refused(String),
    Os { op: &'static str, source: E },
}

impl<E: fmt::Display> fmt::Display for MappedExecError<E> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Refused(what) => write!(f, "mapped-file execution refused: {what}"),
            Self::Os { op, source } => write!(f, "mapped-file {op} failed: {source}"),
        }
    }
}

impl<E> From<Refusal> for MappedExecError<E> {
    fn from(r: Refusal) -> Self {
        Self::Refused(alloc::format!("{r}"))
    }
}

/// Audit record of one execution. On failure the mapped /
/// opened lists are what completed before the failing
/// operation, and `unwound` records that they were undone.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct MappedExecJournal {
    /// File ids opened by path, in seam order.
    pub opened_files: Vec<u32>,
    /// File ids materialised as unlinked ghosts.
    pub ghost_files: Vec<u32>,
    /// Anon-shared shmids created.
    pub anon_shared: Vec<u64>,
    /// VMA starts mapped (kernel-provided VMAs excluded).
    pub mapped_vmas: Vec<u64>,
    /// Temp fds closed by seam `CloseTemp` operations.
    pub closed_temps: Vec<u32>,
    /// Population runs copied, by disposition.
    pub anon_copy_runs: usize,
    pub cow_overlay_runs: usize,
    pub write_through_runs: usize,
    /// Shared ranges synced after write-through population.
    pub synced_ranges: usize,
    /// Failure path unwound mappings/temp fds.
    pub unwound: bool,
}

fn refused<E>(what: String) -> MappedExecError<E> {
    MappedExecError::Refused(what)
}

/// Execute the mapped-file part of `plan`: seam opens/ghost
/// materialisation/anon-shared creation, VMA maps, temp
/// closes, then population from `pages` per `population`,
/// shared sync, and final protection to the recorded prot.
///
/// `plan.seams` must be the validated seam list (see
/// `restore::extend_with_mapped_files_sockets_and_seams`);
/// it is revalidated here, as are the mapped plan, the
/// population dispositions (re-derived, never trusted from
/// the caller) and the pages-image length, all before the
/// first OS call. Socket seam operations are validated and
/// left for [`crate::socket_exec`].
pub fn execute_mapped_files<O: MappedFileOs>(
    plan: &RestorePlan,
    ghosts: &[(u32, GhostFile)],
    population: &PopulationPlan,
    pages: &[u8],
    os: &mut O,
) -> (MappedExecJournal, Result<(), MappedExecError<O::Error>>) {
    let mut journal = MappedExecJournal::default();
    let mut state = match MappedExecState::prepare(plan, ghosts, population, pages) {
        Ok(state) => state,
        Err(e) => return (journal, Err(e)),
    };
    let result = state
        .open_phase(plan, ghosts, os, &mut journal)
        .and_then(|()| state.map_phase(plan, os, &mut journal))
        .and_then(|()| state.populate_phase(plan, population, pages, os, &mut journal));
    if result.is_err() {
        state.unwind(os, &mut journal);
    }
    (journal, result)
}

fn prevalidate<E>(
    plan: &RestorePlan,
    ghosts: &[(u32, GhostFile)],
    population: &PopulationPlan,
    pages: &[u8],
) -> Result<Vec<crate::mapped_files::RunDisposition>, MappedExecError<E>> {
    if plan.seams.is_empty() {
        return Err(refused(String::from(
            "no seam plan attached; plan seams before executing mapped files",
        )));
    }
    check_mapped_plan(&plan.mapped_files).map_err(|what| refused(String::from(what)))?;
    validate_seams(plan).map_err(|m| refused(alloc::format!("{m}")))?;
    // GPU/device, io_uring and BPF stdio refuse by name here
    // too, so a hand-built plan cannot route them around the
    // plan gate into an executor that has no such operation.
    for entry in &plan.stdio {
        refuse_seam_fd(entry.fd, entry.fd_type)?;
    }
    if population.page_size != PAGE_SIZE {
        return Err(refused(alloc::format!(
            "population page size {} is not the pinned base page size {PAGE_SIZE}",
            population.page_size
        )));
    }
    if pages.len() as u64 != population.pages_bytes {
        return Err(refused(alloc::format!(
            "pages image is {} bytes but the population plan accounts for {}",
            pages.len(),
            population.pages_bytes
        )));
    }
    let runs = classify_population_runs(&plan.mapped_files, population)?;
    for run in &runs {
        let bytes = run
            .run
            .nr_pages
            .checked_mul(population.page_size)
            .ok_or_else(|| refused(String::from("population run overflows")))?;
        let end = run
            .run
            .pages_offset
            .checked_add(bytes)
            .ok_or_else(|| refused(String::from("population run pages offset overflows")))?;
        if end > pages.len() as u64 {
            return Err(refused(alloc::format!(
                "population run at {:#x} draws pages [{}, {end}) outside the {}-byte pages image",
                run.run.vaddr,
                run.run.pages_offset,
                pages.len()
            )));
        }
        let owner = plan
            .mapped_files
            .vmas
            .iter()
            .find(|v| run.run.vaddr >= v.start && run.run.vaddr < v.end)
            .ok_or_else(|| refused(String::from("population run outside every VMA")))?;
        if owner.prot == 0 {
            return Err(refused(alloc::format!(
                "population run at {:#x} lies in PROT_NONE guard VMA [{:#x}, {:#x})",
                run.run.vaddr,
                owner.start,
                owner.end
            )));
        }
    }
    for vma in &plan.mapped_files.vmas {
        if vma.prot & !(PROT_READ | PROT_WRITE | PROT_EXEC) != 0 {
            return Err(refused(alloc::format!(
                "VMA [{:#x}, {:#x}) prot {:#x} carries unknown PROT bits",
                vma.start,
                vma.end,
                vma.prot
            )));
        }
        if vma.flags & !MAP_KNOWN != 0 {
            return Err(refused(alloc::format!(
                "VMA [{:#x}, {:#x}) flags {:#x} carry unknown MAP bits",
                vma.start,
                vma.end,
                vma.flags
            )));
        }
        if vma.flags & MAP_HUGETLB != 0 {
            return Err(refused(alloc::format!(
                "VMA [{:#x}, {:#x}) is MAP_HUGETLB; huge-page mapped files refuse by name",
                vma.start,
                vma.end
            )));
        }
        if vma.start % PAGE_SIZE != 0 || vma.end % PAGE_SIZE != 0 {
            return Err(refused(alloc::format!(
                "VMA [{:#x}, {:#x}) is not page-aligned",
                vma.start,
                vma.end
            )));
        }
    }
    // Every ghost the seams materialise must arrive with its
    // payload; a head without contents would restore a short
    // deleted file.
    for op in &plan.seams {
        if let SeamOp::CreateUnlinkedGhost { file_id, size, .. } = op {
            match ghosts.iter().find(|(id, _)| id == file_id) {
                Some((_, ghost)) if ghost.payload.len() as u64 == *size => {}
                Some((_, ghost)) => {
                    return Err(refused(alloc::format!(
                        "ghost file id {file_id} seam expects {size} payload bytes, \
                         supplied ghost carries {}",
                        ghost.payload.len()
                    )));
                }
                None => {
                    return Err(refused(alloc::format!(
                        "ghost file id {file_id} has no supplied ghost image; \
                         refusing to reopen its recorded path"
                    )));
                }
            }
        }
    }
    Ok(runs)
}

/// Prepared mapped-file execution state: the validated
/// population dispositions plus what the phases have opened /
/// mapped so far. The production backend holds one of these
/// in the forked child across the executor's three mapped
/// steps; [`execute_mapped_files`] runs the same phases
/// back-to-back. A phase failure leaves the state unwindable
/// exactly once via [`MappedExecState::unwind`].
pub(crate) struct MappedExecState {
    /// Temp fds currently held (opened, not yet closed).
    held_temps: Vec<u32>,
    /// Mappings made, for unwind: (start, len).
    mapped: Vec<(u64, u64)>,
    /// Population runs with dispositions, re-derived at
    /// prepare time, never trusted from the caller.
    runs: Vec<crate::mapped_files::RunDisposition>,
}

impl MappedExecState {
    /// Validate everything decidable before the first OS
    /// call (seams, mapped plan, stdio refusals, population
    /// accounting, ghost payloads).
    pub(crate) fn prepare<E>(
        plan: &RestorePlan,
        ghosts: &[(u32, GhostFile)],
        population: &PopulationPlan,
        pages: &[u8],
    ) -> Result<Self, MappedExecError<E>> {
        Ok(Self {
            held_temps: Vec::new(),
            mapped: Vec::new(),
            runs: prevalidate(plan, ghosts, population, pages)?,
        })
    }

    /// Undo what the phases did, reverse order: unmap every
    /// VMA this execution mapped, close every temp fd still
    /// held. Idempotent: a second call undoes nothing.
    pub(crate) fn unwind<O: MappedFileOs>(&mut self, os: &mut O, journal: &mut MappedExecJournal) {
        for (addr, len) in self.mapped.iter().rev() {
            os.unmap(*addr, *len);
        }
        self.mapped.clear();
        for fd in self.held_temps.iter().rev() {
            os.close(*fd);
        }
        self.held_temps.clear();
        journal.unwound = true;
    }

    /// `OpenMappedFiles` phase: one open per file identity
    /// (identity-verified), ghost materialisation unlinked,
    /// anon-shared object creation. Maps nothing.
    pub(crate) fn open_phase<O: MappedFileOs>(
        &mut self,
        plan: &RestorePlan,
        ghosts: &[(u32, GhostFile)],
        os: &mut O,
        journal: &mut MappedExecJournal,
    ) -> Result<(), MappedExecError<O::Error>> {
        let os_err = |op: &'static str| move |source| MappedExecError::Os { op, source };
        let state = self;
        // Seam operations in order, open phase only: opens,
        // ghost materialisation, anon-shared creation. Map /
        // close / socket ops belong to later phases / modules.
        for op in &plan.seams {
            match op {
                SeamOp::OpenMappedFile {
                    file_id,
                    temp_fd,
                    path,
                    shared,
                } => {
                    let write = *shared
                        && (plan.mapped_files.vmas.iter().any(|v| {
                            v.backing == VmaBacking::FileShared { file_id: *file_id }
                                && v.prot & PROT_WRITE != 0
                        }) || state.runs.iter().any(|r| {
                            r.kind == RunDispositionKind::WriteThroughShared
                                && plan.mapped_files.vmas.iter().any(|v| {
                                    v.backing == VmaBacking::FileShared { file_id: *file_id }
                                        && r.run.vaddr >= v.start
                                        && r.run.vaddr < v.end
                                })
                        }));
                    os.open_mapped(path, write, *temp_fd)
                        .map_err(os_err("open mapped file"))?;
                    state.held_temps.push(*temp_fd);
                    journal.opened_files.push(*file_id);
                    verify_open_identity(plan, *file_id, *temp_fd, os)?;
                }
                SeamOp::CreateUnlinkedGhost {
                    file_id,
                    temp_fd,
                    mode,
                    ..
                } => {
                    os.create_unlinked(*mode, *temp_fd)
                        .map_err(os_err("create unlinked ghost"))?;
                    state.held_temps.push(*temp_fd);
                    journal.ghost_files.push(*file_id);
                }
                SeamOp::WriteGhostPayload {
                    file_id, temp_fd, ..
                } => {
                    // Prevalidated: the ghost and its exact
                    // payload are present.
                    let ghost = &ghosts.iter().find(|(id, _)| id == file_id).unwrap().1;
                    os.write_all_at(*temp_fd, 0, &ghost.payload)
                        .map_err(os_err("write ghost payload"))?;
                    let identity = os
                        .identity(*temp_fd)
                        .map_err(os_err("stat materialised ghost"))?;
                    if identity.size != ghost.payload.len() as u64
                        || identity.mode & S_IFMT != S_IFREG
                    {
                        return Err(refused(alloc::format!(
                            "materialised ghost file id {file_id} is {} bytes mode {:#o}, \
                         expected {} bytes regular file",
                            identity.size,
                            identity.mode,
                            ghost.payload.len()
                        )));
                    }
                    verify_open_identity(plan, *file_id, *temp_fd, os)?;
                }
                SeamOp::CreateAnonShared {
                    shmid,
                    temp_fd,
                    total_len,
                } => {
                    os.create_unlinked(0o600, *temp_fd)
                        .map_err(os_err("create anon-shared object"))?;
                    state.held_temps.push(*temp_fd);
                    journal.anon_shared.push(*shmid);
                    os.truncate(*temp_fd, *total_len)
                        .map_err(os_err("size anon-shared object"))?;
                    let identity = os
                        .identity(*temp_fd)
                        .map_err(os_err("stat anon-shared object"))?;
                    if identity.size != *total_len {
                        return Err(refused(alloc::format!(
                            "anon-shared shmid {shmid} object is {} bytes, expected {total_len}",
                            identity.size
                        )));
                    }
                }
                SeamOp::MapVma { .. }
                | SeamOp::CloseTemp { .. }
                | SeamOp::SocketCreate { .. }
                | SeamOp::SocketBind { .. }
                | SeamOp::SocketListen { .. }
                | SeamOp::SocketShutdown { .. } => {}
            }
        }
        Ok(())
    }

    /// `MapVmas` phase: map every planned VMA fixed at its
    /// recorded address (kernel-provided VMAs map nothing),
    /// writable where a population run will land, then close
    /// temp fds in seam (reverse allocation) order.
    pub(crate) fn map_phase<O: MappedFileOs>(
        &mut self,
        plan: &RestorePlan,
        os: &mut O,
        journal: &mut MappedExecJournal,
    ) -> Result<(), MappedExecError<O::Error>> {
        let os_err = |op: &'static str| move |source| MappedExecError::Os { op, source };
        let state = self;
        for op in &plan.seams {
            match op {
                SeamOp::MapVma {
                    start,
                    end,
                    backing,
                    temp_fd,
                    file_offset,
                } => {
                    if *backing == VmaBacking::KernelProvided {
                        continue;
                    }
                    let vma = plan
                        .mapped_files
                        .vmas
                        .iter()
                        .find(|v| v.start == *start)
                        .unwrap();
                    let needs_write = state
                        .runs
                        .iter()
                        .any(|r| r.run.vaddr >= vma.start && r.run.vaddr < vma.end);
                    let map_prot = if needs_write {
                        vma.prot | PROT_WRITE
                    } else {
                        vma.prot
                    };
                    let shared = matches!(
                        backing,
                        VmaBacking::FileShared { .. } | VmaBacking::AnonShared { .. }
                    );
                    os.map_fixed(
                        *start,
                        end - start,
                        map_prot,
                        shared,
                        vma.flags,
                        *temp_fd,
                        *file_offset,
                    )
                    .map_err(os_err("map VMA"))?;
                    state.mapped.push((*start, end - start));
                    journal.mapped_vmas.push(*start);
                }
                SeamOp::CloseTemp { temp_fd } => {
                    os.close(*temp_fd);
                    state.held_temps.retain(|fd| fd != temp_fd);
                    journal.closed_temps.push(*temp_fd);
                }
                SeamOp::OpenMappedFile { .. }
                | SeamOp::CreateUnlinkedGhost { .. }
                | SeamOp::WriteGhostPayload { .. }
                | SeamOp::CreateAnonShared { .. }
                | SeamOp::SocketCreate { .. }
                | SeamOp::SocketBind { .. }
                | SeamOp::SocketListen { .. }
                | SeamOp::SocketShutdown { .. } => {}
            }
        }
        Ok(())
    }

    /// `PopulatePages` phase: copy present runs by
    /// disposition (anon copy / COW overlay / shared
    /// write-through + sync), then protect every populated
    /// VMA back to exactly its recorded prot.
    pub(crate) fn populate_phase<O: MappedFileOs>(
        &mut self,
        plan: &RestorePlan,
        population: &PopulationPlan,
        pages: &[u8],
        os: &mut O,
        journal: &mut MappedExecJournal,
    ) -> Result<(), MappedExecError<O::Error>> {
        let os_err = |op: &'static str| move |source| MappedExecError::Os { op, source };
        let runs = &self.runs;

        // Population, by disposition. The mapping is writable at
        // this point wherever a run lands (see map_prot above).
        for run in runs {
            let bytes_len = (run.run.nr_pages * population.page_size) as usize;
            let offset = run.run.pages_offset as usize;
            let bytes = &pages[offset..offset + bytes_len];
            os.copy_in(run.run.vaddr, bytes)
                .map_err(os_err("populate pages"))?;
            match run.kind {
                RunDispositionKind::AnonCopy => journal.anon_copy_runs += 1,
                RunDispositionKind::CowOverlay => journal.cow_overlay_runs += 1,
                RunDispositionKind::WriteThroughShared => {
                    journal.write_through_runs += 1;
                    os.sync_shared(run.run.vaddr, bytes_len as u64)
                        .map_err(os_err("sync shared mapping"))?;
                    journal.synced_ranges += 1;
                }
            }
        }

        // Final protection: exactly the recorded prot, no
        // writable window left behind from population.
        for vma in &plan.mapped_files.vmas {
            if vma.backing == VmaBacking::KernelProvided {
                continue;
            }
            let needs_write = runs
                .iter()
                .any(|r| r.run.vaddr >= vma.start && r.run.vaddr < vma.end);
            if needs_write && vma.prot & PROT_WRITE == 0 {
                os.protect(vma.start, vma.end - vma.start, vma.prot)
                    .map_err(os_err("protect VMA to recorded prot"))?;
            }
        }
        Ok(())
    }
}

/// Verify a just-opened/materialised file against the
/// recorded identity of every VMA naming it: regular file,
/// recorded size/mode when present, and large enough to
/// cover every mapping window (page-rounded EOF).
fn verify_open_identity<O: MappedFileOs>(
    plan: &RestorePlan,
    file_id: u32,
    temp_fd: u32,
    os: &mut O,
) -> Result<(), MappedExecError<O::Error>> {
    let identity = os.identity(temp_fd).map_err(|source| MappedExecError::Os {
        op: "stat mapped file",
        source,
    })?;
    if identity.mode & S_IFMT != S_IFREG {
        return Err(refused(alloc::format!(
            "mapped file id {file_id} opened as mode {:#o}, not a regular file; \
             refusing to map a replaced inode",
            identity.mode
        )));
    }
    for vma in plan.mapped_files.vmas.iter().filter(|v| {
        matches!(
            v.backing,
            VmaBacking::FilePrivate { file_id: id } | VmaBacking::FileShared { file_id: id }
            if id == file_id
        )
    }) {
        if let Some(size) = vma.file_size {
            if identity.size != size {
                return Err(refused(alloc::format!(
                    "mapped file id {file_id} ({}) is {} bytes, image recorded {size}; \
                     replaced or truncated since the dump, refusing to map it",
                    vma.path.as_deref().unwrap_or("?"),
                    identity.size
                )));
            }
        }
        if let Some(mode) = vma.file_mode {
            if (mode & S_IFMT != 0 && identity.mode & S_IFMT != mode & S_IFMT)
                || identity.mode & 0o7777 != mode & 0o7777
            {
                return Err(refused(alloc::format!(
                    "mapped file id {file_id} ({}) mode is {:#o}, image recorded {:#o}; \
                     refusing to map a replaced inode",
                    vma.path.as_deref().unwrap_or("?"),
                    identity.mode,
                    mode
                )));
            }
        }
        if !vma.build_id.is_empty() {
            verify_build_id(file_id, vma, temp_fd, identity.size, os)?;
        }
        let rounded_eof = identity
            .size
            .checked_add(PAGE_SIZE - 1)
            .map(|s| s & !(PAGE_SIZE - 1))
            .ok_or_else(|| refused(String::from("mapped file size overflows")))?;
        let map_end = vma
            .file_offset
            .checked_add(vma.end - vma.start)
            .ok_or_else(|| refused(String::from("file VMA length overflows")))?;
        if identity.size == 0 || map_end > rounded_eof {
            return Err(refused(alloc::format!(
                "mapped file id {file_id} ({}) is {} bytes but VMA [{:#x}, {:#x}) \
                 maps to file offset {map_end}; truncated since the dump",
                vma.path.as_deref().unwrap_or("?"),
                identity.size,
                vma.start,
                vma.end
            )));
        }
    }
    Ok(())
}

/// Extract the `NT_GNU_BUILD_ID` descriptor from an ELF
/// image head (first 1 MiB upstream; the caller caps the
/// read the same way). Little-endian ELF32/ELF64 only — the
/// pinned subset is x86_64-first. `None` when the file is
/// not ELF or carries no build-id note in the bytes given.
pub fn elf_build_id(bytes: &[u8]) -> Option<Vec<u8>> {
    if bytes.len() < 16 || &bytes[0..4] != b"\x7fELF" || bytes[5] != 1 {
        return None;
    }
    let u16_at = |at: usize| -> Option<u16> {
        Some(u16::from_le_bytes(bytes.get(at..at + 2)?.try_into().ok()?))
    };
    let u32_at = |at: usize| -> Option<u32> {
        Some(u32::from_le_bytes(bytes.get(at..at + 4)?.try_into().ok()?))
    };
    let u64_at = |at: usize| -> Option<u64> {
        Some(u64::from_le_bytes(bytes.get(at..at + 8)?.try_into().ok()?))
    };
    // (phoff, phentsize, phnum, phdr field offsets)
    let (phoff, phentsize, phnum) = match bytes[4] {
        2 => (
            u64_at(32)? as usize,
            u16_at(54)? as usize,
            u16_at(56)? as usize,
        ),
        1 => (
            u32_at(28)? as usize,
            u16_at(42)? as usize,
            u16_at(44)? as usize,
        ),
        _ => return None,
    };
    if phentsize == 0 || phnum > 1024 {
        return None;
    }
    for i in 0..phnum {
        let ph = phoff.checked_add(i.checked_mul(phentsize)?)?;
        if u32_at(ph)? != 4 {
            continue; // PT_NOTE
        }
        let (offset, filesz) = if bytes[4] == 2 {
            (u64_at(ph + 8)? as usize, u64_at(ph + 32)? as usize)
        } else {
            (u32_at(ph + 4)? as usize, u32_at(ph + 16)? as usize)
        };
        let mut at = offset;
        let end = offset.checked_add(filesz)?.min(bytes.len());
        while at + 12 <= end {
            let namesz = u32_at(at)? as usize;
            let descsz = u32_at(at + 4)? as usize;
            let note_type = u32_at(at + 8)?;
            let name_at = at + 12;
            let desc_at = name_at.checked_add(namesz.checked_add(3)? & !3)?;
            let next = desc_at.checked_add(descsz.checked_add(3)? & !3)?;
            if next > end + 3 {
                return None;
            }
            if note_type == 3 && bytes.get(name_at..name_at + namesz) == Some(b"GNU\0".as_slice()) {
                return bytes.get(desc_at..desc_at + descsz).map(<[u8]>::to_vec);
            }
            at = next;
        }
    }
    None
}

fn verify_build_id<O: MappedFileOs>(
    file_id: u32,
    vma: &crate::mapped_files::MappedVma,
    temp_fd: u32,
    file_size: u64,
    os: &mut O,
) -> Result<(), MappedExecError<O::Error>> {
    // Upstream maps at most the first 1 MiB to find the
    // build-id note; same cap here.
    let want = file_size.min(1024 * 1024) as usize;
    let mut head = alloc::vec![0u8; want];
    let mut done = 0usize;
    while done < want {
        let n = os
            .read_at(temp_fd, done as u64, &mut head[done..])
            .map_err(|source| MappedExecError::Os {
                op: "read mapped file build-id",
                source,
            })?;
        if n == 0 {
            break;
        }
        done += n;
    }
    head.truncate(done);
    let actual = elf_build_id(&head).ok_or_else(|| {
        refused(alloc::format!(
            "mapped file id {file_id} ({}) carries no ELF build-id note but the              image recorded one; refusing to map a replaced inode",
            vma.path.as_deref().unwrap_or("?")
        ))
    })?;
    // Recorded words are the build-id bytes memcpy'd into a
    // zero-padded u32 array (little-endian on x86_64).
    let mut recorded: Vec<u8> = Vec::with_capacity(vma.build_id.len() * 4);
    for word in &vma.build_id {
        recorded.extend_from_slice(&word.to_le_bytes());
    }
    let mut padded = actual.clone();
    while padded.len() % 4 != 0 {
        padded.push(0);
    }
    if padded != recorded {
        return Err(refused(alloc::format!(
            "mapped file id {file_id} ({}) build-id differs from the image;              refusing to map a replaced inode",
            vma.path.as_deref().unwrap_or("?")
        )));
    }
    Ok(())
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
mod linux;
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
pub use linux::{LinuxError, LinuxMappedFileOs};

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mapped_files::{MappedFilePlan, MappedVma, SharedGroup};
    use crate::restore::{extend_with_mapped_files_sockets_and_seams, RestoreStep};
    use crate::restore_seams::CallerIds;
    use crate::sockets::{PlannedSocket, PlannedSocketKind, SocketPlan};
    use crate::{FdType, FdinfoEntry};
    use alloc::vec;

    #[derive(Default)]
    struct FakeOs {
        ops: Vec<String>,
        fail_on: Option<&'static str>,
        identities: Vec<(u32, OpenFileIdentity)>,
    }

    impl FakeOs {
        fn record(&mut self, op: String) -> Result<(), &'static str> {
            let fail = self.fail_on == Some(op.split(' ').next().unwrap_or(""));
            self.ops.push(op);
            if fail {
                Err("injected failure")
            } else {
                Ok(())
            }
        }
        fn identity_for(&self, fd: u32) -> OpenFileIdentity {
            self.identities
                .iter()
                .find(|(f, _)| *f == fd)
                .map(|(_, i)| *i)
                .unwrap_or(OpenFileIdentity {
                    size: 0x8000,
                    mode: 0o100644,
                    ino: 1,
                    dev: 1,
                })
        }
    }

    impl MappedFileOs for FakeOs {
        type Error = &'static str;
        fn open_mapped(
            &mut self,
            path: &str,
            write: bool,
            want_fd: u32,
        ) -> Result<(), Self::Error> {
            self.record(alloc::format!("open {path} write={write} fd={want_fd}"))
        }
        fn create_unlinked(&mut self, mode: u32, want_fd: u32) -> Result<(), Self::Error> {
            self.record(alloc::format!("unlinked mode={mode:#o} fd={want_fd}"))
        }
        fn truncate(&mut self, fd: u32, len: u64) -> Result<(), Self::Error> {
            // Anon-shared sizing: identity then reports len.
            self.identities.retain(|(f, _)| *f != fd);
            self.identities.push((
                fd,
                OpenFileIdentity {
                    size: len,
                    mode: 0o100600,
                    ino: 2,
                    dev: 1,
                },
            ));
            self.record(alloc::format!("truncate fd={fd} len={len}"))
        }
        fn write_all_at(&mut self, fd: u32, offset: u64, bytes: &[u8]) -> Result<(), Self::Error> {
            self.identities.retain(|(f, _)| *f != fd);
            self.identities.push((
                fd,
                OpenFileIdentity {
                    size: offset + bytes.len() as u64,
                    mode: 0o100600,
                    ino: 3,
                    dev: 1,
                },
            ));
            self.record(alloc::format!(
                "write fd={fd} off={offset} len={}",
                bytes.len()
            ))
        }
        fn read_at(
            &mut self,
            _fd: u32,
            _offset: u64,
            _buf: &mut [u8],
        ) -> Result<usize, Self::Error> {
            Ok(0)
        }
        fn identity(&mut self, fd: u32) -> Result<OpenFileIdentity, Self::Error> {
            self.ops.push(alloc::format!("stat fd={fd}"));
            Ok(self.identity_for(fd))
        }
        fn map_fixed(
            &mut self,
            addr: u64,
            len: u64,
            prot: u32,
            shared: bool,
            _flags: u32,
            fd: Option<u32>,
            offset: u64,
        ) -> Result<(), Self::Error> {
            self.record(alloc::format!(
                "map {addr:#x} len={len} prot={prot} shared={shared} fd={fd:?} off={offset}"
            ))
        }
        fn protect(&mut self, addr: u64, len: u64, prot: u32) -> Result<(), Self::Error> {
            self.record(alloc::format!("protect {addr:#x} len={len} prot={prot}"))
        }
        fn copy_in(&mut self, addr: u64, bytes: &[u8]) -> Result<(), Self::Error> {
            self.record(alloc::format!("copy {addr:#x} len={}", bytes.len()))
        }
        fn sync_shared(&mut self, addr: u64, len: u64) -> Result<(), Self::Error> {
            self.record(alloc::format!("sync {addr:#x} len={len}"))
        }
        fn unmap(&mut self, addr: u64, len: u64) {
            self.ops.push(alloc::format!("unmap {addr:#x} len={len}"));
        }
        fn close(&mut self, fd: u32) {
            self.ops.push(alloc::format!("close fd={fd}"));
        }
    }

    fn vma(
        start: u64,
        backing: VmaBacking,
        path: Option<&str>,
        prot: u32,
        file_size: Option<u64>,
    ) -> MappedVma {
        MappedVma {
            start,
            end: start + 0x2000,
            backing,
            path: path.map(String::from),
            file_offset: 0,
            prot,
            flags: 0,
            file_size,
            file_mode: None,
            build_id: Vec::new(),
        }
    }

    fn plan() -> RestorePlan {
        let base = RestorePlan {
            image_pid: 7,
            image_pgid: 7,
            image_sid: 7,
            pid_renumbered: true,
            stdio: vec![FdinfoEntry {
                id: 1,
                flags: 0,
                fd_type: FdType::Reg,
                fd: 0,
            }],
            mapped_files: MappedFilePlan {
                vmas: Vec::new(),
                shared_groups: Vec::new(),
            },
            sockets: SocketPlan {
                sockets: Vec::new(),
            },
            seams: Vec::new(),
            steps: vec![RestoreStep::ForkStoppedChild],
        };
        let mapped = MappedFilePlan {
            vmas: vec![
                // Ghost-backed shared file, mapped twice.
                vma(
                    0x10000,
                    VmaBacking::FileShared { file_id: 5 },
                    Some("/deleted/app.dat"),
                    PROT_READ | PROT_WRITE,
                    Some(8192),
                ),
                vma(
                    0x20000,
                    VmaBacking::FileShared { file_id: 5 },
                    Some("/deleted/app.dat"),
                    PROT_READ | PROT_WRITE,
                    Some(8192),
                ),
                // File-private, read-only recorded prot.
                vma(
                    0x30000,
                    VmaBacking::FilePrivate { file_id: 6 },
                    Some("/usr/lib/libc.so"),
                    PROT_READ,
                    Some(0x8000),
                ),
                vma(0x40000, VmaBacking::AnonShared { shmid: 9 }, None, 3, None),
                vma(0x50000, VmaBacking::AnonPrivate, None, 3, None),
            ],
            shared_groups: vec![
                SharedGroup {
                    backing: VmaBacking::FileShared { file_id: 5 },
                    vma_starts: vec![0x10000, 0x20000],
                },
                SharedGroup {
                    backing: VmaBacking::AnonShared { shmid: 9 },
                    vma_starts: vec![0x40000],
                },
            ],
        };
        let sockets = SocketPlan {
            sockets: vec![PlannedSocket {
                fd: 3,
                id: 11,
                kind: PlannedSocketKind::UdpUnbound {
                    family: 2,
                    shutdown: 0,
                },
                sock_flags: 0,
                v6only: None,
            }],
        };
        extend_with_mapped_files_sockets_and_seams(
            base,
            mapped,
            sockets,
            &[(5, ghost())],
            CallerIds {
                uid: 1000,
                gid: 1000,
            },
        )
        .unwrap()
    }

    fn ghost() -> GhostFile {
        GhostFile {
            uid: 1000,
            gid: 1000,
            mode: 0o100600,
            ino: Some(42),
            size: Some(8192),
            symlnk_target: None,
            payload_len: 8192,
            payload: vec![0x5a; 8192],
        }
    }

    fn population() -> (PopulationPlan, Vec<u8>) {
        let runs = vec![
            crate::pagemap::PageRun {
                vaddr: 0x10000,
                nr_pages: 1,
                pages_offset: 0,
            },
            crate::pagemap::PageRun {
                vaddr: 0x30000,
                nr_pages: 1,
                pages_offset: 4096,
            },
            crate::pagemap::PageRun {
                vaddr: 0x50000,
                nr_pages: 1,
                pages_offset: 8192,
            },
        ];
        (
            PopulationPlan {
                pages_id: 1,
                page_size: PAGE_SIZE,
                runs,
                total_pages: 3,
                pages_bytes: 12288,
            },
            vec![0xa5; 12288],
        )
    }

    #[test]
    fn executes_seams_populates_by_disposition_and_protects() {
        let plan = plan();
        let (population, pages) = population();
        let mut os = FakeOs::default();
        let (journal, result) =
            execute_mapped_files(&plan, &[(5, ghost())], &population, &pages, &mut os);
        result.unwrap();
        assert_eq!(journal.ghost_files, [5]);
        assert_eq!(journal.opened_files, [6]);
        assert_eq!(journal.anon_shared, [9]);
        assert_eq!(journal.mapped_vmas.len(), 5);
        assert_eq!(journal.write_through_runs, 1);
        assert_eq!(journal.cow_overlay_runs, 1);
        assert_eq!(journal.anon_copy_runs, 1);
        assert_eq!(journal.synced_ranges, 1);
        assert!(!journal.unwound);
        // Ghost path never opened; shared file opened zero
        // times by path, private once read-only.
        assert!(!os.ops.iter().any(|op| op.contains("/deleted")));
        assert!(os
            .ops
            .iter()
            .any(|op| op.starts_with("open /usr/lib/libc.so write=false")));
        // Sync only the write-through range; COW/anon never.
        assert_eq!(os.ops.iter().filter(|op| op.starts_with("sync")).count(), 1);
        assert!(os.ops.iter().any(|op| op == "sync 0x10000 len=4096"));
        // Read-only private VMA mapped writable for the
        // overlay, protected back to PROT_READ afterwards.
        assert!(os
            .ops
            .iter()
            .any(|op| op.starts_with("map 0x30000") && op.contains("prot=3")));
        assert!(os
            .ops
            .iter()
            .any(|op| op == "protect 0x30000 len=8192 prot=1"));
        // Socket seam ops untouched by this executor.
        assert!(!os.ops.iter().any(|op| op.contains("socket")));
    }

    #[test]
    fn failure_unwinds_maps_and_temps_reverse() {
        let plan = plan();
        let (population, pages) = population();
        let mut os = FakeOs {
            fail_on: Some("copy"),
            ..FakeOs::default()
        };
        let (journal, result) =
            execute_mapped_files(&plan, &[(5, ghost())], &population, &pages, &mut os);
        assert!(matches!(
            result,
            Err(MappedExecError::Os {
                op: "populate pages",
                ..
            })
        ));
        assert!(journal.unwound);
        let unmaps: Vec<&String> = os.ops.iter().filter(|op| op.starts_with("unmap")).collect();
        assert_eq!(unmaps.len(), 5);
        assert!(unmaps[0].contains("0x50000"), "reverse order: {unmaps:?}");
    }

    #[test]
    fn replaced_file_and_bad_pages_refuse_before_mapping() {
        let plan = plan();
        let (population, pages) = population();
        // Private file identity reports the wrong size: the
        // open happens, verification refuses, nothing maps,
        // temps unwind.
        let mut os = FakeOs::default();
        // Temp fds start above restored fds 0 and 3.
        os.identities.push((
            5,
            OpenFileIdentity {
                size: 4096,
                mode: 0o100644,
                ino: 9,
                dev: 1,
            },
        ));
        let (journal, result) =
            execute_mapped_files(&plan, &[(5, ghost())], &population, &pages, &mut os);
        assert!(matches!(result, Err(MappedExecError::Refused(_))));
        assert!(journal.mapped_vmas.is_empty());
        assert!(journal.unwound);
        // Pages length mismatch touches nothing at all.
        let mut os = FakeOs::default();
        let (_, result) =
            execute_mapped_files(&plan, &[(5, ghost())], &population, &pages[..10], &mut os);
        assert!(matches!(result, Err(MappedExecError::Refused(_))));
        assert!(os.ops.is_empty());
        // Missing ghost image refuses; path never reopened.
        let mut os = FakeOs::default();
        let (_, result) = execute_mapped_files(&plan, &[], &population, &pages, &mut os);
        assert!(matches!(result, Err(MappedExecError::Refused(_))));
        assert!(os.ops.is_empty());
    }

    #[test]
    fn hugetlb_and_bpf_stdio_refuse_by_name_touching_nothing() {
        let (population, pages) = population();
        let mut p = plan();
        p.mapped_files.vmas[4].flags = MAP_HUGETLB;
        let mut os = FakeOs::default();
        let (_, result) = execute_mapped_files(&p, &[(5, ghost())], &population, &pages, &mut os);
        assert!(matches!(result, Err(MappedExecError::Refused(_))));
        assert!(os.ops.is_empty());
        let mut p = plan();
        p.stdio[0].fd_type = FdType::BpfMap;
        let mut os = FakeOs::default();
        let (_, result) = execute_mapped_files(&p, &[(5, ghost())], &population, &pages, &mut os);
        assert!(matches!(result, Err(MappedExecError::Refused(_))));
        assert!(os.ops.is_empty());
    }

    #[test]
    fn elf_build_id_parses_gnu_note_and_rejects_junk() {
        // Minimal ELF64: one PT_NOTE phdr, GNU build-id note.
        let mut elf = vec![0u8; 64 + 56 + 12 + 4 + 20];
        elf[0..4].copy_from_slice(b"\x7fELF");
        elf[4] = 2; // ELFCLASS64
        elf[5] = 1; // little-endian
        elf[32..40].copy_from_slice(&64u64.to_le_bytes()); // e_phoff
        elf[54..56].copy_from_slice(&56u16.to_le_bytes()); // e_phentsize
        elf[56..58].copy_from_slice(&1u16.to_le_bytes()); // e_phnum
        let ph = 64;
        elf[ph..ph + 4].copy_from_slice(&4u32.to_le_bytes()); // PT_NOTE
        elf[ph + 8..ph + 16].copy_from_slice(&120u64.to_le_bytes()); // p_offset
        elf[ph + 32..ph + 40].copy_from_slice(&36u64.to_le_bytes()); // p_filesz
        let note = 120;
        elf[note..note + 4].copy_from_slice(&4u32.to_le_bytes()); // namesz
        elf[note + 4..note + 8].copy_from_slice(&20u32.to_le_bytes()); // descsz
        elf[note + 8..note + 12].copy_from_slice(&3u32.to_le_bytes()); // NT_GNU_BUILD_ID
        elf[note + 12..note + 16].copy_from_slice(b"GNU\0");
        elf[note + 16..note + 36].copy_from_slice(&[0xab; 20]);
        assert_eq!(elf_build_id(&elf), Some(vec![0xab; 20]));
        assert_eq!(elf_build_id(b"not an elf at all........"), None);
        assert_eq!(elf_build_id(&elf[..40]), None);
    }
}
