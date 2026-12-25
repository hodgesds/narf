// SPDX-License-Identifier: MIT OR Apache-2.0
//! CRIU socket execution — the production seam backend for
//! #4262 (remainder of #4054/#4157).
//!
//! The socket planner ([`crate::sockets`]), seam planner
//! ([`crate::restore_seams`]) and executor sequencing
//! ([`crate::executor`]) decide *whether* and *in what order*
//! sockets restore. This module does the work those layers
//! planned, behind the [`SocketOs`] trait so the contract is
//! testable without an OS and the OS binding is one small
//! auditable surface:
//!
//! - **Exact fd placement.** Each socket is created at its
//!   recorded fd number; an occupied target fd is an error,
//!   never clobbered (a restored stdio fd or an unrelated
//!   open description must survive a failed restore).
//! - **Recorded shape, verified.** `SOCK_NONBLOCK`/
//!   `SOCK_CLOEXEC` ride in the create type, `IPV6_V6ONLY` is
//!   applied before bind, then bind, then the bound name is
//!   read back (`getsockname`) and must equal the recorded
//!   family/address/port (inet) or name bytes (unix) — a
//!   socket bound somewhere else refuses instead of resuming
//!   with the wrong endpoint. Listen and the recorded
//!   `sk_shutdown` mask apply last, in seam order.
//! - **All-or-nothing.** Any failure closes every socket this
//!   execution created (reverse order) and unlinks exactly
//!   the pathname unix sockets this execution bound — never
//!   a pre-existing path (bind failing `EADDRINUSE` on one
//!   leaves it untouched), never an abstract name. The
//!   journal records what completed so a caller can assert
//!   the unwind, not trust it.
//!
//! Connected TCP/unix/UDP, non-empty socket options/perms,
//! dup-fd sockets, and GPU/io_uring/BPF fds refuse by name in
//! the planner and have no operation here; the plan and seam
//! list are revalidated before the first OS call so a
//! hand-built plan cannot smuggle one past. The #4157
//! production backend ([`crate::production`]) calls the
//! per-socket entry point for each `CreateSocket` step
//! inside the forked child, after validating the whole
//! socket plan before the fork.
//!
//! [`LinuxSocketOs`] is the Linux-ABI binding (raw x86_64
//! syscalls, no libc): the restorer runs as a Linux-ABI
//! process, on NARF after kexec or on a Linux host for
//! fixtures.

extern crate alloc;

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;

use crate::executor::validate_seams;
use crate::restore::RestorePlan;
use crate::restore_seams::{refuse_seam_fd, SeamOp, SocketKindTag};
use crate::sockets::{
    PlannedSocket, PlannedSocketKind, AF_INET, AF_INET6, AF_UNIX, IPPROTO_UDP, SOCK_CLOEXEC,
    SOCK_DGRAM, SOCK_NONBLOCK, SOCK_SEQPACKET, SOCK_STREAM,
};
use crate::{Refusal, IPPROTO_TCP};

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
mod linux;
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
pub use linux::{LinuxError, LinuxSocketOs};

/// The OS operations socket execution needs. `create` must
/// place the new socket at exactly `want_fd` and fail if it
/// is occupied, never clobber an existing fd. Address words
/// are the image's recorded words: each word's little-endian
/// bytes are the network-order address bytes (127.0.0.1 is
/// the word `0x0100_007f` in `inetsk.img`).
pub trait SocketOs {
    type Error: fmt::Display;

    /// `socket(family, sock_type, proto)` placed at `want_fd`.
    /// `sock_type` carries the base type plus the recorded
    /// `SOCK_NONBLOCK`/`SOCK_CLOEXEC` flags.
    fn create(
        &mut self,
        family: u32,
        sock_type: u32,
        proto: u32,
        want_fd: u32,
    ) -> Result<(), Self::Error>;
    /// `setsockopt(IPPROTO_IPV6, IPV6_V6ONLY, on)`, before bind.
    fn set_v6only(&mut self, fd: u32, on: bool) -> Result<(), Self::Error>;
    fn bind_inet(
        &mut self,
        fd: u32,
        family: u32,
        addr: &[u32],
        port: u32,
    ) -> Result<(), Self::Error>;
    /// Bind a unix name: pathname bytes, or abstract (leading
    /// NUL). Never called with an empty (unnamed) name.
    fn bind_unix(&mut self, fd: u32, name: &[u8]) -> Result<(), Self::Error>;
    fn listen(&mut self, fd: u32, backlog: u32) -> Result<(), Self::Error>;
    /// Apply a `sk_shutdown` mask (1 read, 2 write, 3 both).
    fn shutdown(&mut self, fd: u32, mask: u32) -> Result<(), Self::Error>;
    /// Bound inet name as (family, address words, port).
    fn sockname_inet(&mut self, fd: u32) -> Result<(u32, Vec<u32>, u32), Self::Error>;
    /// Bound unix name bytes; empty when unnamed.
    fn sockname_unix(&mut self, fd: u32) -> Result<Vec<u8>, Self::Error>;
    /// Unlink a pathname this execution bound (unwind only).
    fn unlink_path(&mut self, path: &[u8]);
    fn close(&mut self, fd: u32);
}

/// Why socket execution failed: a named refusal decided
/// before (or without) touching the OS, or a named OS
/// operation that failed (after unwinding).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SocketExecError<E> {
    Refused(String),
    Os { op: &'static str, source: E },
}

impl<E: fmt::Display> fmt::Display for SocketExecError<E> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Refused(what) => write!(f, "socket execution refused: {what}"),
            Self::Os { op, source } => write!(f, "socket {op} failed: {source}"),
        }
    }
}

impl<E> From<Refusal> for SocketExecError<E> {
    fn from(r: Refusal) -> Self {
        Self::Refused(alloc::format!("{r}"))
    }
}

/// Audit record of one execution. On failure the lists are
/// what completed before the failing operation, and
/// `unwound` records that they were undone.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct SocketExecJournal {
    /// Socket fds created, in execution (fd) order.
    pub created: Vec<u32>,
    /// Socket fds bound (and sockname-verified).
    pub bound: Vec<u32>,
    /// Socket fds listening.
    pub listening: Vec<u32>,
    /// Socket fds whose recorded shutdown was applied.
    pub shutdown_applied: Vec<u32>,
    /// Failure path unwound created sockets/bound pathnames.
    pub unwound: bool,
}

fn refused<E>(what: String) -> SocketExecError<E> {
    SocketExecError::Refused(what)
}

/// Create parameters for one planned socket:
/// (family, base type, proto, binds, backlog, shutdown).
fn shape(socket: &PlannedSocket) -> (u32, u32, u32, bool, Option<u32>, u32) {
    match &socket.kind {
        PlannedSocketKind::TcpListener {
            family,
            backlog,
            shutdown,
            ..
        } => (
            *family,
            SOCK_STREAM,
            IPPROTO_TCP,
            true,
            Some(*backlog),
            *shutdown,
        ),
        PlannedSocketKind::TcpBound {
            family, shutdown, ..
        } => (*family, SOCK_STREAM, IPPROTO_TCP, true, None, *shutdown),
        PlannedSocketKind::TcpUnconnected { family, shutdown } => {
            (*family, SOCK_STREAM, IPPROTO_TCP, false, None, *shutdown)
        }
        PlannedSocketKind::UdpBound {
            family, shutdown, ..
        } => (*family, SOCK_DGRAM, IPPROTO_UDP, true, None, *shutdown),
        PlannedSocketKind::UdpUnbound { family, shutdown } => {
            (*family, SOCK_DGRAM, IPPROTO_UDP, false, None, *shutdown)
        }
        PlannedSocketKind::UnixListener {
            sock_type,
            backlog,
            shutdown,
            ..
        } => (AF_UNIX, *sock_type, 0, true, Some(*backlog), *shutdown),
        PlannedSocketKind::UnixBound {
            sock_type,
            name,
            shutdown,
        } => (AF_UNIX, *sock_type, 0, !name.is_empty(), None, *shutdown),
    }
}

fn tag_of(kind: &PlannedSocketKind) -> SocketKindTag {
    match kind {
        PlannedSocketKind::TcpListener { .. } => SocketKindTag::TcpListener,
        PlannedSocketKind::TcpBound { .. } => SocketKindTag::TcpBound,
        PlannedSocketKind::TcpUnconnected { .. } => SocketKindTag::TcpUnconnected,
        PlannedSocketKind::UdpBound { .. } => SocketKindTag::UdpBound,
        PlannedSocketKind::UdpUnbound { .. } => SocketKindTag::UdpUnbound,
        PlannedSocketKind::UnixListener { .. } => SocketKindTag::UnixListener,
        PlannedSocketKind::UnixBound { .. } => SocketKindTag::UnixBound,
    }
}

/// Revalidate one planned socket's shape: a hand-built plan
/// gets the planner's refusals, not a free pass to the OS.
fn check_socket<E>(socket: &PlannedSocket) -> Result<(), SocketExecError<E>> {
    let fd = socket.fd;
    if socket.sock_flags & !(SOCK_NONBLOCK | SOCK_CLOEXEC) != 0 {
        return Err(refused(alloc::format!(
            "fd {fd}: sock_flags {:#x} outside SOCK_NONBLOCK/SOCK_CLOEXEC",
            socket.sock_flags
        )));
    }
    let (_, _, _, _, _, shutdown) = shape(socket);
    if shutdown > 3 {
        return Err(refused(alloc::format!(
            "fd {fd}: sk_shutdown value {shutdown} outside NONE/READ/WRITE/BOTH"
        )));
    }
    let check_inet = |family: u32, addr: &[u32], port: u32| -> Result<(), SocketExecError<E>> {
        let want = match family {
            AF_INET => 1,
            AF_INET6 => 4,
            other => {
                return Err(refused(alloc::format!(
                    "fd {fd}: inet socket family {other}; only AF_INET/AF_INET6 \
                     are in this slice"
                )))
            }
        };
        if !addr.is_empty() && addr.len() != want {
            return Err(refused(alloc::format!(
                "fd {fd}: bind address has {} words, family {family} wants {want}",
                addr.len()
            )));
        }
        if port > 65_535 {
            return Err(refused(alloc::format!(
                "fd {fd}: inet port {port} outside 0..=65535"
            )));
        }
        Ok(())
    };
    match &socket.kind {
        PlannedSocketKind::TcpListener {
            family, addr, port, ..
        } => {
            check_inet(*family, addr, *port)?;
            if *port == 0 {
                return Err(refused(alloc::format!(
                    "fd {fd}: listening TCP socket on ephemeral port 0; \
                     the assigned port is not in the image"
                )));
            }
        }
        PlannedSocketKind::TcpBound {
            family, addr, port, ..
        }
        | PlannedSocketKind::UdpBound {
            family, addr, port, ..
        } => {
            check_inet(*family, addr, *port)?;
            if *port == 0 {
                return Err(refused(alloc::format!(
                    "fd {fd}: bound inet socket with port 0"
                )));
            }
        }
        PlannedSocketKind::TcpUnconnected { family, .. }
        | PlannedSocketKind::UdpUnbound { family, .. } => {
            check_inet(*family, &[], 0)?;
        }
        PlannedSocketKind::UnixListener {
            sock_type, name, ..
        } => {
            check_unix::<E>(fd, *sock_type, name)?;
            if name.is_empty() {
                return Err(refused(alloc::format!(
                    "fd {fd}: listening unix socket with no name to rebind"
                )));
            }
        }
        PlannedSocketKind::UnixBound {
            sock_type, name, ..
        } => check_unix::<E>(fd, *sock_type, name)?,
    }
    // v6only is an AF_INET6 inet option; anywhere else it is
    // recorded state this executor would silently drop.
    if socket.v6only.is_some() {
        let family = shape(socket).0;
        if family != AF_INET6 {
            return Err(refused(alloc::format!(
                "fd {fd}: v6only recorded on a non-AF_INET6 socket (family {family})"
            )));
        }
    }
    Ok(())
}

fn check_unix<E>(fd: u32, sock_type: u32, name: &[u8]) -> Result<(), SocketExecError<E>> {
    if !matches!(sock_type, SOCK_STREAM | SOCK_DGRAM | SOCK_SEQPACKET) {
        return Err(refused(alloc::format!(
            "fd {fd}: unix socket type {sock_type}; only stream/dgram/seqpacket \
             are in this slice"
        )));
    }
    let name_max = if name.first() == Some(&0) { 108 } else { 107 };
    if name.len() > name_max {
        return Err(refused(alloc::format!(
            "fd {fd}: unix socket name is {} bytes, over the sun_path bound",
            name.len()
        )));
    }
    if !name.is_empty() && name[0] != 0 && name[0] != b'/' {
        return Err(refused(alloc::format!(
            "fd {fd}: unix pathname socket with a relative name; \
             rebinding it would depend on the restorer cwd"
        )));
    }
    if name.contains(&0) && name[0] != 0 {
        return Err(refused(alloc::format!(
            "fd {fd}: unix pathname socket name carries an interior NUL"
        )));
    }
    Ok(())
}

/// The seam socket operations the plan must carry, in order:
/// create/bind/listen/shutdown per socket in fd order.
fn expected_seam_ops(ordered: &[&PlannedSocket]) -> Vec<SeamOp> {
    let mut ops = Vec::new();
    for socket in ordered {
        let (_, _, _, binds, backlog, shutdown) = shape(socket);
        ops.push(SeamOp::SocketCreate {
            fd: socket.fd,
            kind: tag_of(&socket.kind),
        });
        if binds {
            ops.push(SeamOp::SocketBind { fd: socket.fd });
        }
        if let Some(backlog) = backlog {
            ops.push(SeamOp::SocketListen {
                fd: socket.fd,
                backlog,
            });
        }
        if shutdown != 0 {
            ops.push(SeamOp::SocketShutdown {
                fd: socket.fd,
                shutdown,
            });
        }
    }
    ops
}

/// Execute the socket part of `plan` against `os`, returning
/// the journal on both paths. `plan.seams` must be the
/// validated seam list (see
/// `restore::extend_with_mapped_files_sockets_and_seams`);
/// the whole seam list, stdio refusals, fd collisions, each
/// socket's shape, and the exact socket seam sequence are
/// revalidated before the first OS call.
pub fn execute_sockets<O: SocketOs>(
    plan: &RestorePlan,
    os: &mut O,
) -> (SocketExecJournal, Result<(), SocketExecError<O::Error>>) {
    let mut journal = SocketExecJournal::default();
    let result = validate_socket_plan(plan).and_then(|ordered| {
        for socket in &ordered {
            create_one_socket(socket, os, &mut journal)?;
        }
        Ok(())
    });
    if let Err(e) = result {
        unwind_sockets(plan, os, &mut journal);
        return (journal, Err(e));
    }
    (journal, Ok(()))
}

/// Revalidate the whole socket plan (seams, stdio
/// refusals, fd collisions, dup ids, each socket's shape,
/// exact seam sequence) before any OS call, returning the
/// sockets in fd order. The production backend runs this
/// before forking so a hand-built plan refuses with no
/// child to kill.
pub(crate) fn validate_socket_plan<E>(
    plan: &RestorePlan,
) -> Result<Vec<PlannedSocket>, SocketExecError<E>> {
    validate_seams(plan).map_err(|m| refused(alloc::format!("{m}")))?;
    for entry in &plan.stdio {
        refuse_seam_fd(entry.fd, entry.fd_type)?;
    }
    let mut ordered: Vec<PlannedSocket> = plan.sockets.sockets.clone();
    ordered.sort_by_key(|s| s.fd);
    for (i, socket) in ordered.iter().enumerate() {
        if plan.stdio.iter().any(|e| e.fd == socket.fd)
            || ordered[..i].iter().any(|s| s.fd == socket.fd)
        {
            return Err(refused(alloc::format!(
                "socket fd {} collides with a stdio or socket fd",
                socket.fd
            )));
        }
        if ordered[..i].iter().any(|s| s.id == socket.id) {
            return Err(refused(alloc::format!(
                "fd {}: socket id {} already planned at another fd \
                 (dup fd); dup-fd restore is not in this slice",
                socket.fd,
                socket.id
            )));
        }
        check_socket(socket)?;
    }
    // The seam socket sequence must be exactly the plan's:
    // bind/listen/shutdown drift refuses before any OS call,
    // not halfway through creating sockets.
    let seam_socket_ops: Vec<SeamOp> = plan
        .seams
        .iter()
        .filter(|op| {
            matches!(
                op,
                SeamOp::SocketCreate { .. }
                    | SeamOp::SocketBind { .. }
                    | SeamOp::SocketListen { .. }
                    | SeamOp::SocketShutdown { .. }
            )
        })
        .cloned()
        .collect();
    if seam_socket_ops != expected_seam_ops(&ordered.iter().collect::<Vec<_>>()) {
        return Err(refused(String::from(
            "seam socket operations disagree with the socket plan",
        )));
    }

    Ok(ordered)
}

/// Create one planned socket at its exact fd: v6only
/// before bind, bind + sockname verification, listen,
/// recorded shutdown. The socket is re-checked here so a
/// hand-built one cannot bypass the planner's refusals.
/// On failure the caller unwinds via [`unwind_sockets`]
/// (the journal records exactly what completed).
pub(crate) fn create_one_socket<O: SocketOs>(
    socket: &PlannedSocket,
    os: &mut O,
    journal: &mut SocketExecJournal,
) -> Result<(), SocketExecError<O::Error>> {
    check_socket(socket)?;

    let (family, base_type, proto, binds, backlog, shutdown) = shape(socket);
    os.create(family, base_type | socket.sock_flags, proto, socket.fd)
        .map_err(|source| SocketExecError::Os {
            op: "create",
            source,
        })?;
    journal.created.push(socket.fd);
    if let Some(on) = socket.v6only {
        os.set_v6only(socket.fd, on)
            .map_err(|source| SocketExecError::Os {
                op: "set IPV6_V6ONLY",
                source,
            })?;
    }
    if binds {
        match &socket.kind {
            PlannedSocketKind::TcpListener {
                family, addr, port, ..
            }
            | PlannedSocketKind::TcpBound {
                family, addr, port, ..
            }
            | PlannedSocketKind::UdpBound {
                family, addr, port, ..
            } => {
                os.bind_inet(socket.fd, *family, addr, *port)
                    .map_err(|source| SocketExecError::Os { op: "bind", source })?;
                journal.bound.push(socket.fd);
                // Read the bound name back: resuming with
                // a different endpoint than recorded is a
                // different socket, however bind reported.
                let (got_family, got_addr, got_port) =
                    os.sockname_inet(socket.fd)
                        .map_err(|source| SocketExecError::Os {
                            op: "getsockname",
                            source,
                        })?;
                let want_words = if *family == AF_INET { 1 } else { 4 };
                let mut want_addr = alloc::vec![0u32; want_words];
                want_addr[..addr.len()].copy_from_slice(addr);
                if got_family != *family || got_port != *port || got_addr != want_addr {
                    return Err(refused(alloc::format!(
                        "fd {}: bound inet name (family {got_family}, \
                             addr {got_addr:?}, port {got_port}) disagrees \
                             with the recorded bind (family {family}, \
                             addr {want_addr:?}, port {port})",
                        socket.fd
                    )));
                }
            }
            PlannedSocketKind::UnixListener { name, .. }
            | PlannedSocketKind::UnixBound { name, .. } => {
                os.bind_unix(socket.fd, name)
                    .map_err(|source| SocketExecError::Os { op: "bind", source })?;
                journal.bound.push(socket.fd);
                let got = os
                    .sockname_unix(socket.fd)
                    .map_err(|source| SocketExecError::Os {
                        op: "getsockname",
                        source,
                    })?;
                if got != *name {
                    return Err(refused(alloc::format!(
                        "fd {}: bound unix name {got:?} disagrees with \
                             the recorded name {name:?}",
                        socket.fd
                    )));
                }
            }
            PlannedSocketKind::TcpUnconnected { .. } | PlannedSocketKind::UdpUnbound { .. } => {
                unreachable!("binds is false")
            }
        }
    }
    if let Some(backlog) = backlog {
        os.listen(socket.fd, backlog)
            .map_err(|source| SocketExecError::Os {
                op: "listen",
                source,
            })?;
        journal.listening.push(socket.fd);
    }
    if shutdown != 0 {
        os.shutdown(socket.fd, shutdown)
            .map_err(|source| SocketExecError::Os {
                op: "shutdown",
                source,
            })?;
        journal.shutdown_applied.push(socket.fd);
    }
    Ok(())
}

/// Unwind exactly what completed, reverse order: unlink
/// pathname unix sockets this execution bound, close
/// created sockets. A pathname whose bind failed
/// (pre-existing path) is not in `bound` and is never
/// unlinked; abstract names are never unlinked.
pub(crate) fn unwind_sockets<O: SocketOs>(
    plan: &RestorePlan,
    os: &mut O,
    journal: &mut SocketExecJournal,
) {
    for socket in plan
        .sockets
        .sockets
        .iter()
        .filter(|s| journal.bound.contains(&s.fd))
        .collect::<Vec<_>>()
        .into_iter()
        .rev()
    {
        if let PlannedSocketKind::UnixListener { name, .. }
        | PlannedSocketKind::UnixBound { name, .. } = &socket.kind
        {
            if !name.is_empty() && name[0] != 0 {
                os.unlink_path(name);
            }
        }
    }
    for fd in journal.created.iter().rev() {
        os.close(*fd);
    }
    journal.unwound = !journal.created.is_empty();
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mapped_files::MappedFilePlan;
    use crate::restore::extend_with_mapped_files_sockets_and_seams;
    use crate::restore_seams::CallerIds;
    use crate::sockets::SocketPlan;
    use crate::{FdType, FdinfoEntry};
    use alloc::vec;

    #[derive(Default)]
    struct FakeOs {
        ops: Vec<String>,
        fail_on: Option<&'static str>,
        sockname_override: Option<Vec<u8>>,
    }

    impl FakeOs {
        fn record(&mut self, op: &'static str, what: String) -> Result<(), String> {
            self.ops.push(what);
            if self.fail_on == Some(op) {
                return Err(alloc::format!("{op} boom"));
            }
            Ok(())
        }
    }

    impl SocketOs for FakeOs {
        type Error = String;
        fn create(&mut self, family: u32, ty: u32, proto: u32, fd: u32) -> Result<(), String> {
            self.record(
                "create",
                alloc::format!("create fam={family} ty={ty:#x} proto={proto} fd={fd}"),
            )
        }
        fn set_v6only(&mut self, fd: u32, on: bool) -> Result<(), String> {
            self.record("v6only", alloc::format!("v6only fd={fd} on={on}"))
        }
        fn bind_inet(
            &mut self,
            fd: u32,
            family: u32,
            addr: &[u32],
            port: u32,
        ) -> Result<(), String> {
            self.record(
                "bind",
                alloc::format!("bind fd={fd} fam={family} addr={addr:?} port={port}"),
            )
        }
        fn bind_unix(&mut self, fd: u32, name: &[u8]) -> Result<(), String> {
            self.record("bind", alloc::format!("bind fd={fd} name={name:?}"))
        }
        fn listen(&mut self, fd: u32, backlog: u32) -> Result<(), String> {
            self.record("listen", alloc::format!("listen fd={fd} backlog={backlog}"))
        }
        fn shutdown(&mut self, fd: u32, mask: u32) -> Result<(), String> {
            self.record("shutdown", alloc::format!("shutdown fd={fd} mask={mask}"))
        }
        fn sockname_inet(&mut self, fd: u32) -> Result<(u32, Vec<u32>, u32), String> {
            self.ops.push(alloc::format!("sockname fd={fd}"));
            // Echo the plan's first inet bind in these tests.
            Ok((AF_INET, vec![0x0100_007f], 8080))
        }
        fn sockname_unix(&mut self, fd: u32) -> Result<Vec<u8>, String> {
            self.ops.push(alloc::format!("sockname fd={fd}"));
            Ok(self
                .sockname_override
                .clone()
                .unwrap_or_else(|| b"/run/app.sock".to_vec()))
        }
        fn unlink_path(&mut self, path: &[u8]) {
            self.ops.push(alloc::format!("unlink {path:?}"));
        }
        fn close(&mut self, fd: u32) {
            self.ops.push(alloc::format!("close fd={fd}"));
        }
    }

    fn plan(sockets: Vec<PlannedSocket>) -> RestorePlan {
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
            steps: Vec::new(),
        };
        extend_with_mapped_files_sockets_and_seams(
            base,
            MappedFilePlan {
                vmas: Vec::new(),
                shared_groups: Vec::new(),
            },
            SocketPlan { sockets },
            &[],
            CallerIds {
                uid: 1000,
                gid: 1000,
            },
        )
        .expect("seams plan")
    }

    fn tcp_listener() -> PlannedSocket {
        PlannedSocket {
            fd: 5,
            id: 19,
            kind: PlannedSocketKind::TcpListener {
                family: AF_INET,
                addr: vec![0x0100_007f],
                port: 8080,
                backlog: 128,
                shutdown: 1,
            },
            sock_flags: SOCK_NONBLOCK | SOCK_CLOEXEC,
            v6only: None,
        }
    }

    fn unix_listener() -> PlannedSocket {
        PlannedSocket {
            fd: 6,
            id: 20,
            kind: PlannedSocketKind::UnixListener {
                sock_type: SOCK_STREAM,
                name: b"/run/app.sock".to_vec(),
                backlog: 16,
                shutdown: 0,
            },
            sock_flags: 0,
            v6only: None,
        }
    }

    #[test]
    fn executes_in_seam_order_with_flags() {
        let plan = plan(vec![unix_listener(), tcp_listener()]);
        let mut os = FakeOs::default();
        let (journal, result) = execute_sockets(&plan, &mut os);
        result.expect("executes");
        assert_eq!(journal.created, vec![5, 6]);
        assert_eq!(journal.bound, vec![5, 6]);
        assert_eq!(journal.listening, vec![5, 6]);
        assert_eq!(journal.shutdown_applied, vec![5]);
        assert!(!journal.unwound);
        assert_eq!(
            os.ops,
            vec![
                alloc::format!(
                    "create fam=2 ty={:#x} proto=6 fd=5",
                    SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC
                ),
                "bind fd=5 fam=2 addr=[16777343] port=8080".into(),
                "sockname fd=5".into(),
                "listen fd=5 backlog=128".into(),
                "shutdown fd=5 mask=1".into(),
                "create fam=1 ty=0x1 proto=0 fd=6".into(),
                "bind fd=6 name=[47, 114, 117, 110, 47, 97, 112, 112, 46, 115, 111, 99, 107]"
                    .into(),
                "sockname fd=6".into(),
                "listen fd=6 backlog=16".into(),
            ]
        );
    }

    #[test]
    fn failure_unwinds_reverse_and_unlinks_only_ours() {
        let plan = plan(vec![tcp_listener(), unix_listener()]);
        let mut os = FakeOs {
            fail_on: Some("listen"),
            ..Default::default()
        };
        // First listen (fd 5) fails: fd 6 never created, the
        // inet bind leaves no pathname to unlink.
        let (journal, result) = execute_sockets(&plan, &mut os);
        assert!(result.is_err());
        assert!(journal.unwound);
        assert_eq!(os.ops.last().map(String::as_str), Some("close fd=5"));
        assert!(!os.ops.iter().any(|op| op.starts_with("unlink")));
    }

    #[test]
    fn sockname_mismatch_refuses_and_unwinds() {
        let plan = plan(vec![unix_listener()]);
        let mut os = FakeOs {
            sockname_override: Some(b"/run/other.sock".to_vec()),
            ..Default::default()
        };
        let (journal, result) = execute_sockets(&plan, &mut os);
        let err = result.expect_err("mismatch refuses");
        assert!(alloc::format!("{err}").contains("disagrees"));
        assert!(journal.unwound);
        // Bind completed, so our pathname unlinks, then close.
        assert!(os.ops.iter().any(|op| op.starts_with("unlink")));
        assert_eq!(os.ops.last().map(String::as_str), Some("close fd=6"));
    }

    #[test]
    fn seam_drift_refuses_before_any_os_call() {
        let mut plan = plan(vec![tcp_listener()]);
        plan.seams
            .retain(|op| !matches!(op, SeamOp::SocketListen { .. }));
        let mut os = FakeOs::default();
        let (journal, result) = execute_sockets(&plan, &mut os);
        assert!(result.is_err());
        assert!(os.ops.is_empty(), "no OS call on drift: {:?}", os.ops);
        assert!(!journal.unwound);
    }

    #[test]
    fn dup_id_and_bad_shape_refuse_before_any_os_call() {
        let mut dup = tcp_listener();
        dup.fd = 7;
        let plan = plan(vec![tcp_listener(), dup]);
        let mut os = FakeOs::default();
        let (_, result) = execute_sockets(&plan, &mut os);
        assert!(alloc::format!("{}", result.expect_err("dup refuses")).contains("dup fd"));
        assert!(os.ops.is_empty());
    }
}
