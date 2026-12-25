//! CRIU restore seam operations — ghost materialisation,
//! mapped-file/socket creation order, temp-fd allocation and
//! failure unwinding (#4261/#4262 remainders, #4157 executor
//! seams, #4054).
//!
//! The plan gate ([`crate::restore`]) and executor
//! ([`crate::executor`]) decide *whether* and *in what step
//! order* a slice-1 image restores. This module decides the
//! operation list inside the `OpenMappedFiles` / `MapVmas` /
//! `CreateSocket` steps, which is where the remaining
//! correctness hazards live:
//!
//! - **Deleted-but-open (ghost) files are materialised
//!   unlinked, never reopened by path.** A VMA whose reg-file
//!   id has a ghost image gets `CreateUnlinkedGhost` +
//!   payload write + size verification against a temp fd;
//!   the recorded path appears in no operation. Ghost creds
//!   must be the caller's own (a ghost claiming another
//!   uid/gid, or setuid/setgid mode bits, is a cred-escalation
//!   image and refuses), symlink ghosts refuse, and a size /
//!   payload disagreement refuses instead of restoring a
//!   short file. Input contract: the mapped-file plan was
//!   built with ghost ids resolved through reg-files (the
//!   plan gate's ghost refusal is the conservative default
//!   until its wiring passes ghosts through to here); this
//!   planner reclassifies ghost-backed VMAs so the path is
//!   never opened.
//! - **Shared identity is one open.** Every distinct file id
//!   and anon-shared shmid gets exactly one temp fd, however
//!   many VMAs map it, so `MAP_SHARED` VMAs share one object
//!   and file-shared population writes through it.
//! - **Temp fds never clobber restored fds.** Allocation
//!   starts above every stdio/socket fd in the plan and is
//!   checked against them; temp fds close after mapping, in
//!   reverse allocation order.
//! - **Sockets decompose in bind order.** Create, then bind,
//!   then listen, then the recorded shutdown — never listen
//!   before bind, never shutdown a socket that does not exist
//!   yet. Connected TCP/unix/UDP have no
//!   [`PlannedSocketKind`] variant and cannot be expressed
//!   here; GPU/io_uring/BPF fds refuse by name
//!   ([`refuse_seam_fd`]).
//! - **Failure unwinds exactly what completed.**
//!   [`unwind_ops`] turns a completed prefix into cleanup in
//!   reverse order: close temp fds, close created sockets,
//!   unlink pathname unix sockets this restore bound (never
//!   abstract names, never a path it did not create), and
//!   never close a restored stdio fd — the executor's
//!   kill-child remains the backstop, this is the tidy path
//!   that leaves no bound pathname or leaked temp fd behind.
//!
//! Nothing here opens, maps, binds or writes: this module
//! plans. [`crate::mapped_exec`] executes the mapped-file
//! operations and [`crate::socket_exec`] the socket
//! operations against a real OS binding, and
//! [`crate::production`] drives both inside the forked
//! child through to sigreturn resume.

extern crate alloc;

use alloc::string::String;
use alloc::vec::Vec;

use crate::mapped_files::{GhostFile, MappedFilePlan, VmaBacking};
use crate::restore::RestorePlan;
use crate::sockets::{PlannedSocket, PlannedSocketKind, SocketPlan};
use crate::{FdType, Refusal, Result};

fn unsupported(what: String) -> Refusal {
    Refusal::UnsupportedImage { what }
}

fn invalid(what: String) -> Refusal {
    Refusal::InvalidImage { what }
}

/// Caller creds a ghost must match. Slice 1 restores only the
/// caller's own tree; anything else is escalation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CallerIds {
    pub uid: u32,
    pub gid: u32,
}

/// One seam operation, in execution order. Temp fds are
/// planner-allocated and disjoint from every restored fd.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SeamOp {
    /// Create an unlinked regular file for a ghost (O_TMPFILE
    /// shape), owned by the caller, mode without setid bits.
    CreateUnlinkedGhost {
        file_id: u32,
        temp_fd: u32,
        mode: u32,
        size: u64,
    },
    /// Write the ghost payload from the image into the
    /// unlinked file, then verify its size. The recorded
    /// path is never opened.
    WriteGhostPayload {
        file_id: u32,
        temp_fd: u32,
        bytes: u64,
    },
    /// Open a mapped file once for every VMA naming it.
    /// `shared` records that at least one VMA maps it
    /// `MAP_SHARED`, so the open must not be a private copy.
    OpenMappedFile {
        file_id: u32,
        temp_fd: u32,
        path: String,
        shared: bool,
    },
    /// Create one anon-shared (shmem) object for a group.
    CreateAnonShared {
        shmid: u64,
        temp_fd: u32,
        total_len: u64,
    },
    /// Map one VMA. `temp_fd` is `None` for anon-private and
    /// kernel-provided VMAs (the latter maps nothing and is
    /// emitted only so the op list accounts for every VMA).
    MapVma {
        start: u64,
        end: u64,
        backing: VmaBacking,
        temp_fd: Option<u32>,
        file_offset: u64,
    },
    /// Close a temp fd after every VMA using it is mapped.
    CloseTemp {
        temp_fd: u32,
    },
    SocketCreate {
        fd: u32,
        kind: SocketKindTag,
    },
    SocketBind {
        fd: u32,
    },
    SocketListen {
        fd: u32,
        backlog: u32,
    },
    /// Apply the recorded `sk_shutdown` (1/2/3) last.
    SocketShutdown {
        fd: u32,
        shutdown: u32,
    },
}

/// Socket shape tag for the create operation; bind/listen
/// details stay in the plan the backend reads.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SocketKindTag {
    TcpListener,
    TcpBound,
    TcpUnconnected,
    UdpBound,
    UdpUnbound,
    UnixListener,
    UnixBound,
}

impl SocketKindTag {
    fn of(kind: &PlannedSocketKind) -> Self {
        match kind {
            PlannedSocketKind::TcpListener { .. } => Self::TcpListener,
            PlannedSocketKind::TcpBound { .. } => Self::TcpBound,
            PlannedSocketKind::TcpUnconnected { .. } => Self::TcpUnconnected,
            PlannedSocketKind::UdpBound { .. } => Self::UdpBound,
            PlannedSocketKind::UdpUnbound { .. } => Self::UdpUnbound,
            PlannedSocketKind::UnixListener { .. } => Self::UnixListener,
            PlannedSocketKind::UnixBound { .. } => Self::UnixBound,
        }
    }

    fn binds(self) -> bool {
        matches!(
            self,
            Self::TcpListener
                | Self::TcpBound
                | Self::UdpBound
                | Self::UnixListener
                | Self::UnixBound
        )
    }

    fn listens(self) -> bool {
        matches!(self, Self::TcpListener | Self::UnixListener)
    }
}

fn socket_shutdown(kind: &PlannedSocketKind) -> u32 {
    match kind {
        PlannedSocketKind::TcpListener { shutdown, .. }
        | PlannedSocketKind::TcpBound { shutdown, .. }
        | PlannedSocketKind::TcpUnconnected { shutdown, .. }
        | PlannedSocketKind::UdpBound { shutdown, .. }
        | PlannedSocketKind::UdpUnbound { shutdown, .. }
        | PlannedSocketKind::UnixListener { shutdown, .. }
        | PlannedSocketKind::UnixBound { shutdown, .. } => *shutdown,
    }
}

fn socket_backlog(kind: &PlannedSocketKind) -> u32 {
    match kind {
        PlannedSocketKind::TcpListener { backlog, .. }
        | PlannedSocketKind::UnixListener { backlog, .. } => *backlog,
        _ => 0,
    }
}

/// Refuse fd types no seam may recreate, by name. Connected
/// TCP is refused upstream in the socket planner and has no
/// planned kind; GPU/device and io_uring fds surface as EXT,
/// BPF as BPFMAP — all named, none approximated.
pub fn refuse_seam_fd(fd: u32, fd_type: FdType) -> Result<()> {
    let what = match fd_type {
        FdType::BpfMap => "BPF map fd (BPFMAP)",
        FdType::Ext => "external/plugin fd (EXT; GPU/io_uring/device state)",
        FdType::Und => "fd with undefined type (UND)",
        _ => return Ok(()),
    };
    Err(Refusal::UnsupportedFd {
        fd,
        what: String::from(what),
    })
}

const S_ISUID: u32 = 0o4000;
const S_ISGID: u32 = 0o2000;
const S_IFMT: u32 = 0o170000;
const S_IFREG: u32 = 0o100000;
/// Temp fds stay well below any plausible RLIMIT_NOFILE the
/// plan gate would accept; exhaustion refuses, never wraps
/// into a restored fd.
const TEMP_FD_MAX: u32 = 1_000_000;

struct TempFds {
    next: u32,
    restored: Vec<u32>,
    allocated: Vec<u32>,
}

impl TempFds {
    fn alloc(&mut self) -> Result<u32> {
        loop {
            if self.next >= TEMP_FD_MAX {
                return Err(unsupported(String::from(
                    "temp fd space exhausted planning restore seams",
                )));
            }
            let fd = self.next;
            self.next += 1;
            if !self.restored.contains(&fd) {
                self.allocated.push(fd);
                return Ok(fd);
            }
        }
    }
}

fn validate_ghost(file_id: u32, ghost: &GhostFile, caller: CallerIds) -> Result<u64> {
    if ghost.symlnk_target.is_some() {
        return Err(unsupported(alloc::format!(
            "ghost file id {file_id} is a symlink; materialisation refuses by name"
        )));
    }
    if ghost.mode & S_IFMT != 0 && ghost.mode & S_IFMT != S_IFREG {
        return Err(unsupported(alloc::format!(
            "ghost file id {file_id} mode {:#o} is not a regular file",
            ghost.mode
        )));
    }
    if ghost.mode & (S_ISUID | S_ISGID) != 0 {
        return Err(unsupported(alloc::format!(
            "ghost file id {file_id} mode {:#o} carries setuid/setgid bits; \
             cred-escalation image refuses by name",
            ghost.mode
        )));
    }
    if ghost.uid != caller.uid || ghost.gid != caller.gid {
        return Err(unsupported(alloc::format!(
            "ghost file id {file_id} owned by uid {} gid {}, caller is uid {} gid {}; \
             slice 1 restores caller-own state only",
            ghost.uid,
            ghost.gid,
            caller.uid,
            caller.gid
        )));
    }
    if ghost.payload.len() as u64 != ghost.payload_len {
        return Err(invalid(alloc::format!(
            "ghost file id {file_id} records {} payload bytes but carries {};              materialisation would restore a short deleted file",
            ghost.payload_len,
            ghost.payload.len()
        )));
    }
    if let Some(size) = ghost.size {
        if size != ghost.payload_len {
            return Err(invalid(alloc::format!(
                "ghost file id {file_id} records size {size} but carries {} payload bytes",
                ghost.payload_len
            )));
        }
    }
    Ok(ghost.payload_len)
}

/// Plan the seam operations for one restore: ghost
/// materialisation and mapped-file opens first (one temp fd
/// per identity), then every VMA map, temp closes, then
/// socket create/bind/listen/shutdown per socket in fd
/// order. `ghosts` maps reg-file id to its decoded ghost
/// image; an orphan ghost (no VMA names it) refuses, as does
/// a duplicate.
pub fn plan_restore_seams(
    plan: &RestorePlan,
    ghosts: &[(u32, GhostFile)],
    caller: CallerIds,
) -> Result<Vec<SeamOp>> {
    plan_seams(&plan.mapped_files, &plan.sockets, plan, ghosts, caller)
}

/// [`plan_restore_seams`] over the sub-plans directly, for
/// callers (and tests) that hold them separately. Restored
/// fds are taken from `plan`'s stdio + socket lists.
pub fn plan_seams(
    mapped: &MappedFilePlan,
    sockets: &SocketPlan,
    plan: &RestorePlan,
    ghosts: &[(u32, GhostFile)],
    caller: CallerIds,
) -> Result<Vec<SeamOp>> {
    for entry in &plan.stdio {
        refuse_seam_fd(entry.fd, entry.fd_type)?;
    }
    let mut restored: Vec<u32> = plan.stdio.iter().map(|e| e.fd).collect();
    restored.extend(sockets.sockets.iter().map(|s| s.fd));
    for (i, fd) in restored.iter().enumerate() {
        if restored[..i].contains(fd) {
            return Err(invalid(alloc::format!(
                "restored fd {fd} appears twice; seam temp allocation cannot be safe"
            )));
        }
    }
    let floor = restored.iter().max().map(|m| m + 1).unwrap_or(3).max(3);
    let mut temps = TempFds {
        next: floor,
        restored,
        allocated: Vec::new(),
    };

    // Ghost validation first: nothing is planned for an image
    // whose deleted files cannot be materialised honestly.
    let mut ghost_sizes: Vec<(u32, u64, u32)> = Vec::new();
    for (file_id, ghost) in ghosts {
        if ghost_sizes.iter().any(|(id, _, _)| id == file_id) {
            return Err(invalid(alloc::format!(
                "ghost image for file id {file_id} supplied twice"
            )));
        }
        let size = validate_ghost(*file_id, ghost, caller)?;
        let named = mapped.vmas.iter().any(|vma| {
            matches!(
                vma.backing,
                VmaBacking::FilePrivate { file_id: id } | VmaBacking::FileShared { file_id: id }
                if id == *file_id
            )
        });
        if !named {
            return Err(invalid(alloc::format!(
                "ghost image for file id {file_id} names no mapped VMA; orphan ghost"
            )));
        }
        ghost_sizes.push((*file_id, size, ghost.mode & 0o7777));
    }

    let mut ops = Vec::new();
    // One temp fd per identity: file id or anon shmid.
    let mut file_temps: Vec<(u32, u32)> = Vec::new();
    let mut anon_temps: Vec<(u64, u32)> = Vec::new();

    for vma in &mapped.vmas {
        match vma.backing {
            VmaBacking::FilePrivate { file_id } | VmaBacking::FileShared { file_id } => {
                if file_temps.iter().any(|(id, _)| *id == file_id) {
                    continue;
                }
                let temp_fd = temps.alloc()?;
                file_temps.push((file_id, temp_fd));
                if let Some((_, size, mode)) = ghost_sizes.iter().find(|(id, _, _)| *id == file_id)
                {
                    ops.push(SeamOp::CreateUnlinkedGhost {
                        file_id,
                        temp_fd,
                        mode: *mode,
                        size: *size,
                    });
                    ops.push(SeamOp::WriteGhostPayload {
                        file_id,
                        temp_fd,
                        bytes: *size,
                    });
                } else {
                    let path = vma.path.clone().ok_or_else(|| {
                        invalid(alloc::format!(
                            "file VMA [{:#x}, {:#x}) carries no path to open",
                            vma.start,
                            vma.end
                        ))
                    })?;
                    if !path.starts_with('/') {
                        return Err(invalid(alloc::format!(
                            "file id {file_id} path {path:?} is not absolute"
                        )));
                    }
                    let shared = mapped
                        .vmas
                        .iter()
                        .any(|v| v.backing == VmaBacking::FileShared { file_id });
                    ops.push(SeamOp::OpenMappedFile {
                        file_id,
                        temp_fd,
                        path,
                        shared,
                    });
                }
            }
            VmaBacking::AnonShared { shmid } => {
                if anon_temps.iter().any(|(id, _)| *id == shmid) {
                    continue;
                }
                let temp_fd = temps.alloc()?;
                anon_temps.push((shmid, temp_fd));
                // The object must cover every VMA's window
                // into it, not the sum of windows: VMAs at
                // the same offset share pages, VMAs at
                // disjoint offsets extend the object.
                let total_len = mapped
                    .vmas
                    .iter()
                    .filter(|v| v.backing == VmaBacking::AnonShared { shmid })
                    .map(|v| v.file_offset + (v.end - v.start))
                    .max()
                    .unwrap_or(0);
                ops.push(SeamOp::CreateAnonShared {
                    shmid,
                    temp_fd,
                    total_len,
                });
            }
            VmaBacking::AnonPrivate | VmaBacking::KernelProvided => {}
        }
    }

    for vma in &mapped.vmas {
        if vma.start >= vma.end {
            return Err(invalid(alloc::format!(
                "VMA [{:#x}, {:#x}) is empty or inverted",
                vma.start,
                vma.end
            )));
        }
        let temp_fd = match vma.backing {
            VmaBacking::FilePrivate { file_id } | VmaBacking::FileShared { file_id } => Some(
                file_temps
                    .iter()
                    .find(|(id, _)| *id == file_id)
                    .map(|(_, fd)| *fd)
                    .ok_or_else(|| invalid(alloc::format!("file id {file_id} has no temp fd")))?,
            ),
            VmaBacking::AnonShared { shmid } => Some(
                anon_temps
                    .iter()
                    .find(|(id, _)| *id == shmid)
                    .map(|(_, fd)| *fd)
                    .ok_or_else(|| invalid(alloc::format!("anon shmid {shmid} has no temp fd")))?,
            ),
            VmaBacking::AnonPrivate | VmaBacking::KernelProvided => None,
        };
        ops.push(SeamOp::MapVma {
            start: vma.start,
            end: vma.end,
            backing: vma.backing,
            temp_fd,
            file_offset: vma.file_offset,
        });
    }

    // Temp fds close after mapping, reverse allocation order.
    for temp_fd in temps.allocated.iter().rev() {
        ops.push(SeamOp::CloseTemp { temp_fd: *temp_fd });
    }

    let mut ordered: Vec<&PlannedSocket> = sockets.sockets.iter().collect();
    ordered.sort_by_key(|s| s.fd);
    for socket in ordered {
        let tag = SocketKindTag::of(&socket.kind);
        // A unix bound/listener with an empty name is unnamed:
        // create only, no bind to an empty path. Abstract
        // names (leading NUL) bind but never unlink.
        let unix_name: Option<&[u8]> = match &socket.kind {
            PlannedSocketKind::UnixListener { name, .. }
            | PlannedSocketKind::UnixBound { name, .. } => Some(name),
            _ => None,
        };
        let binds = tag.binds() && unix_name.map(|n| !n.is_empty()).unwrap_or(true);
        ops.push(SeamOp::SocketCreate {
            fd: socket.fd,
            kind: tag,
        });
        if binds {
            ops.push(SeamOp::SocketBind { fd: socket.fd });
        }
        if tag.listens() {
            ops.push(SeamOp::SocketListen {
                fd: socket.fd,
                backlog: socket_backlog(&socket.kind),
            });
        }
        let shutdown = socket_shutdown(&socket.kind);
        if shutdown != 0 {
            if shutdown > 3 {
                return Err(invalid(alloc::format!(
                    "socket fd {} shutdown {shutdown} outside NONE/READ/WRITE/BOTH",
                    socket.fd
                )));
            }
            ops.push(SeamOp::SocketShutdown {
                fd: socket.fd,
                shutdown,
            });
        }
    }
    Ok(ops)
}

/// Cleanup for a completed prefix of seam operations, in
/// reverse order. Only what this restore created is undone:
/// temp fds and created sockets close, pathname unix sockets
/// it bound unlink. Restored stdio fds, abstract unix names,
/// and mappings (the executor kills the child) are untouched.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CleanupOp {
    CloseTemp { temp_fd: u32 },
    CloseSocket { fd: u32 },
    UnlinkUnixPath { fd: u32, path: Vec<u8> },
}

pub fn unwind_ops(completed: &[SeamOp], sockets: &SocketPlan) -> Vec<CleanupOp> {
    let mut out = Vec::new();
    let mut closed_temps: Vec<u32> = Vec::new();
    // Temps already closed by a completed CloseTemp must not
    // close twice (the fd number may have been reused).
    for op in completed {
        if let SeamOp::CloseTemp { temp_fd } = op {
            closed_temps.push(*temp_fd);
        }
    }
    for op in completed.iter().rev() {
        match op {
            SeamOp::CreateUnlinkedGhost { temp_fd, .. }
            | SeamOp::OpenMappedFile { temp_fd, .. }
            | SeamOp::CreateAnonShared { temp_fd, .. } => {
                if !closed_temps.contains(temp_fd) {
                    closed_temps.push(*temp_fd);
                    out.push(CleanupOp::CloseTemp { temp_fd: *temp_fd });
                }
            }
            SeamOp::SocketBind { fd } => {
                if let Some(socket) = sockets.sockets.iter().find(|s| s.fd == *fd) {
                    let name = match &socket.kind {
                        PlannedSocketKind::UnixListener { name, .. }
                        | PlannedSocketKind::UnixBound { name, .. } => Some(name),
                        _ => None,
                    };
                    if let Some(name) = name {
                        // Pathname only: abstract (leading NUL)
                        // and unnamed sockets leave no file.
                        if !name.is_empty() && name[0] != 0 {
                            out.push(CleanupOp::UnlinkUnixPath {
                                fd: *fd,
                                path: name.clone(),
                            });
                        }
                    }
                }
            }
            SeamOp::SocketCreate { fd, .. } => {
                out.push(CleanupOp::CloseSocket { fd: *fd });
            }
            _ => {}
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mapped_files::{MappedVma, SharedGroup};
    use crate::restore::RestoreStep;
    use crate::FdinfoEntry;
    use alloc::vec;

    fn ghost(uid: u32) -> GhostFile {
        GhostFile {
            uid,
            gid: 1000,
            mode: 0o100600,
            ino: Some(42),
            size: Some(8192),
            symlnk_target: None,
            payload_len: 8192,
            payload: alloc::vec![0u8; 8192],
        }
    }

    fn plan() -> RestorePlan {
        RestorePlan {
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
                vmas: vec![
                    MappedVma {
                        start: 0x10000,
                        end: 0x12000,
                        backing: VmaBacking::FileShared { file_id: 5 },
                        path: Some(String::from("/deleted/app.dat")),
                        file_offset: 0,
                        prot: 3,
                        flags: 1,
                        file_size: None,
                        file_mode: None,
                        build_id: Vec::new(),
                    },
                    MappedVma {
                        start: 0x20000,
                        end: 0x22000,
                        backing: VmaBacking::FileShared { file_id: 5 },
                        path: Some(String::from("/deleted/app.dat")),
                        file_offset: 0,
                        prot: 3,
                        flags: 1,
                        file_size: None,
                        file_mode: None,
                        build_id: Vec::new(),
                    },
                    MappedVma {
                        start: 0x30000,
                        end: 0x31000,
                        backing: VmaBacking::FilePrivate { file_id: 6 },
                        path: Some(String::from("/usr/lib/libc.so")),
                        file_offset: 0,
                        prot: 3,
                        flags: 1,
                        file_size: None,
                        file_mode: None,
                        build_id: Vec::new(),
                    },
                    MappedVma {
                        start: 0x40000,
                        end: 0x41000,
                        backing: VmaBacking::AnonShared { shmid: 9 },
                        path: None,
                        file_offset: 0,
                        prot: 3,
                        flags: 1,
                        file_size: None,
                        file_mode: None,
                        build_id: Vec::new(),
                    },
                ],
                shared_groups: vec![SharedGroup {
                    backing: VmaBacking::FileShared { file_id: 5 },
                    vma_starts: vec![0x10000, 0x20000],
                }],
            },
            sockets: SocketPlan {
                sockets: vec![
                    PlannedSocket {
                        fd: 3,
                        id: 11,
                        kind: PlannedSocketKind::TcpListener {
                            family: 2,
                            addr: vec![0],
                            port: 8080,
                            backlog: 128,
                            shutdown: 0,
                        },
                        sock_flags: 0,
                        v6only: None,
                    },
                    PlannedSocket {
                        fd: 4,
                        id: 12,
                        kind: PlannedSocketKind::UnixListener {
                            sock_type: 1,
                            name: b"/run/app.sock".to_vec(),
                            backlog: 16,
                            shutdown: 2,
                        },
                        sock_flags: 0,
                        v6only: None,
                    },
                ],
            },
            seams: Vec::new(),
            steps: vec![RestoreStep::ForkStoppedChild],
        }
    }

    #[test]
    fn ghost_materialises_unlinked_and_shared_opens_once() {
        let plan = plan();
        let ops = plan_restore_seams(
            &plan,
            &[(5, ghost(1000))],
            CallerIds {
                uid: 1000,
                gid: 1000,
            },
        )
        .unwrap();
        // Ghost path appears in no open operation.
        assert!(!ops.iter().any(|op| matches!(
            op,
            SeamOp::OpenMappedFile { path, .. } if path.contains("deleted")
        )));
        assert_eq!(
            ops.iter()
                .filter(|op| matches!(op, SeamOp::CreateUnlinkedGhost { .. }))
                .count(),
            1
        );
        // Both shared VMAs map from the one ghost temp fd.
        let ghost_fd = ops.iter().find_map(|op| match op {
            SeamOp::CreateUnlinkedGhost { temp_fd, .. } => Some(*temp_fd),
            _ => None,
        });
        let shared_maps: Vec<_> = ops
            .iter()
            .filter(|op| {
                matches!(
                    op,
                    SeamOp::MapVma {
                        backing: VmaBacking::FileShared { .. },
                        ..
                    }
                )
            })
            .collect();
        assert_eq!(shared_maps.len(), 2);
        assert!(shared_maps.iter().all(|op| matches!(
            op,
            SeamOp::MapVma { temp_fd, .. } if *temp_fd == ghost_fd
        )));
        // Temp fds clear restored fds 0,3,4.
        assert!(ghost_fd.unwrap() > 4);
        // Socket order: create < bind < listen < shutdown.
        let pos = |want: &SeamOp| ops.iter().position(|op| op == want).unwrap();
        assert!(
            pos(&SeamOp::SocketCreate {
                fd: 4,
                kind: SocketKindTag::UnixListener
            }) < pos(&SeamOp::SocketBind { fd: 4 })
        );
        assert!(
            pos(&SeamOp::SocketBind { fd: 4 }) < pos(&SeamOp::SocketListen { fd: 4, backlog: 16 })
        );
        assert!(
            pos(&SeamOp::SocketListen { fd: 4, backlog: 16 })
                < pos(&SeamOp::SocketShutdown { fd: 4, shutdown: 2 })
        );
    }

    #[test]
    fn ghost_cred_escalation_and_orphan_refuse() {
        let plan = plan();
        let caller = CallerIds {
            uid: 1000,
            gid: 1000,
        };
        assert!(plan_restore_seams(&plan, &[(5, ghost(0))], caller).is_err());
        let mut setuid = ghost(1000);
        setuid.mode = 0o104755;
        assert!(plan_restore_seams(&plan, &[(5, setuid)], caller).is_err());
        assert!(plan_restore_seams(&plan, &[(99, ghost(1000))], caller).is_err());
        let mut short = ghost(1000);
        short.payload_len = 4096;
        assert!(plan_restore_seams(&plan, &[(5, short)], caller).is_err());
    }

    #[test]
    fn unwind_closes_and_unlinks_only_what_completed() {
        let plan = plan();
        let ops = plan_restore_seams(
            &plan,
            &[(5, ghost(1000))],
            CallerIds {
                uid: 1000,
                gid: 1000,
            },
        )
        .unwrap();
        let cleanup = unwind_ops(&ops, &plan.sockets);
        // Pathname unix socket unlinks; sockets close; temps
        // already closed by CloseTemp do not close twice.
        assert!(cleanup
            .iter()
            .any(|op| matches!(op, CleanupOp::UnlinkUnixPath { fd: 4, .. })));
        assert_eq!(
            cleanup
                .iter()
                .filter(|op| matches!(op, CleanupOp::CloseSocket { .. }))
                .count(),
            2
        );
        assert!(!cleanup
            .iter()
            .any(|op| matches!(op, CleanupOp::CloseTemp { .. })));
        // Prefix before socket creation unwinds temps only.
        let prefix = &ops[..3];
        let cleanup = unwind_ops(prefix, &plan.sockets);
        assert!(cleanup
            .iter()
            .all(|op| matches!(op, CleanupOp::CloseTemp { .. })));
        assert!(!cleanup.is_empty());
    }

    #[test]
    fn seam_fd_refusals_by_name() {
        assert!(refuse_seam_fd(9, FdType::BpfMap).is_err());
        assert!(refuse_seam_fd(9, FdType::Ext).is_err());
        assert!(refuse_seam_fd(9, FdType::Reg).is_ok());
    }
}
