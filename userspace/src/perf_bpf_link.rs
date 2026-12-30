// SPDX-License-Identifier: GPL-2.0-only
// SPDX-FileCopyrightText: NARF contributors
// Copyright (c) 2011-2014 PLUMgrid, http://plumgrid.com
// Linux sources for portions of this file:
// - kernel/bpf/syscall.c (GPL-2.0-only)
//   Derived work from Linux v7.3
// Modified for NARF, 2026-12-25. What a link to a perf event holds, what its
// release undoes and what it tells of itself (bpf_perf_link_attach,
// bpf_perf_link_release, bpf_perf_link_fill_link_info, bpf_link_show_fdinfo,
// bpf_perf_link_show_fdinfo) are adapted from that file.

//! `BPF_LINK_TYPE_PERF_EVENT`: the program of an event, for as long as somebody
//! has the link.
//!
//! The link holds the event too, so closing the event's own descriptor leaves
//! the program running. The syscalls are in `handlers/sys_bpf_attach.rs` and
//! `handlers/sys_bpf_info.rs`.

use super::bpf::{free_program, set_program, tracepoint_name};
use super::*;
use alloc::string::String;
use core::fmt::Write;
use narf_bpf::idreg::IdRegistry;
use narf_bpf::prog::{BpfProg, BPF_PROG_TYPE_PERF_EVENT};
use narf_lib::tcb_arena::TcbArc;

/// `enum bpf_link_type`.
pub(crate) const BPF_LINK_TYPE_PERF_EVENT: u32 = 7;

/// The links of this kind by their ids, which come from the same sequence as
/// those of all others.
static LINKS: IdRegistry<PerfEventLink> = IdRegistry::new();

/// [`LINKS`].
pub(crate) fn links() -> &'static IdRegistry<PerfEventLink> {
    &LINKS
}

/// `struct bpf_perf_link`.
pub(crate) struct PerfEventLink {
    id: u32,
    prog: Arc<BpfProg>,
    event: TcbArc<dyn FileOps>,
    cookie: u64,
}

/// What a link's program is attached to.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Target {
    /// Overflows of the event with this `type` and `config`.
    Event { type_: u32, config: u64 },
    /// The hits of a tracepoint, by its name if it has one.
    Tracepoint(Option<String>),
}

/// `bpf_perf_link_attach`: a descriptor's file for a new link that attaches
/// `prog` to the perf event `event`.
///
/// # Errors
/// A positive errno: `EBADF` for a file that is no perf event, and those of
/// `set_program`.
pub(crate) fn create(
    prog: Arc<BpfProg>,
    event: TcbArc<dyn FileOps>,
    cookie: u64,
) -> Result<TcbArc<dyn FileOps>, i64> {
    set_program(
        as_perf_event(&event).ok_or(EBADF)?,
        Arc::clone(&prog),
        cookie,
    )?;
    let link = Arc::new(PerfEventLink {
        id: narf_bpf::link::next_link_id(),
        prog,
        event,
        cookie,
    });
    LINKS.insert(link.id, &link);
    Ok(TcbArc::new(PerfEventLinkFile::new(link)))
}

impl PerfEventLink {
    pub(crate) fn id(&self) -> u32 {
        self.id
    }

    pub(crate) fn prog(&self) -> &Arc<BpfProg> {
        &self.prog
    }

    /// `event->bpf_cookie`.
    pub(crate) fn cookie(&self) -> u64 {
        self.cookie
    }

    /// The program is of a type that tells which it is.
    pub(crate) fn target(&self) -> Target {
        match as_perf_event(&self.event) {
            Some(event) if self.prog.linux_prog_type() == Some(BPF_PROG_TYPE_PERF_EVENT) => {
                Target::Event {
                    type_: event.attr.type_,
                    config: event.attr.config,
                }
            }
            event => Target::Tracepoint(event.and_then(tracepoint_name)),
        }
    }
}

impl Drop for PerfEventLink {
    /// `bpf_perf_link_release`.
    fn drop(&mut self) {
        LINKS.remove(self.id);
        if let Some(event) = as_perf_event(&self.event) {
            free_program(event);
        }
    }
}

/// The link behind a descriptor.
pub(crate) struct PerfEventLinkFile {
    link: Arc<PerfEventLink>,
}

impl PerfEventLinkFile {
    pub(crate) fn new(link: Arc<PerfEventLink>) -> Self {
        Self { link }
    }

    pub(crate) fn link(&self) -> &Arc<PerfEventLink> {
        &self.link
    }
}

impl FileOps for PerfEventLinkFile {
    /// Explicit FRAME declaration: BPF/perf link state is shared FRAME core; program runs nest the BPF domain. Retained
    /// allocations are shared-heap and FRAME-reachable from
    /// every scope; see `ioctl_domain` module docs.
    fn ioctl_domain(&self) -> narf_lib::id::DomainId {
        narf_lib::id::DomainId::FRAME
    }

    fn ino(&self) -> u64 {
        narf_filesystem::inode_id::anon_inode().ino
    }

    fn inode_attrs(&self) -> narf_filesystem::InodeAttrs {
        narf_filesystem::inode_id::anon_inode().attrs()
    }

    /// `anon_inode_getfile("bpf_link", ...)`.
    fn anon_name(&self) -> Option<&'static str> {
        Some("bpf_link")
    }

    /// `bpf_dummy_read`.
    fn read<'a>(&'a self, _offset: u64, _buf: &'a mut [u8]) -> FsFuture<'a, usize> {
        Box::pin(async { Err(FsError::Unsupported) })
    }

    /// `bpf_dummy_write`.
    fn write<'a>(&'a self, _offset: u64, _buf: &'a [u8]) -> FsFuture<'a, usize> {
        Box::pin(async { Err(FsError::Unsupported) })
    }

    fn stat(&self) -> Stat {
        Stat {
            size: 0,
            blocks: 0,
            mode: Mode::FILE_RO,
            mtime_cycles: 0,
        }
    }

    /// `bpf_link_show_fdinfo` and `bpf_perf_link_show_fdinfo`.
    fn show_fdinfo(&self, out: &mut String) {
        let link = &self.link;
        // Writing to a string does not fail.
        let _ = write!(out, "link_type:\tperf\nlink_id:\t{}\nprog_tag:\t", link.id);
        for byte in link.prog.tag() {
            let _ = write!(out, "{byte:02x}");
        }
        let _ = writeln!(out, "\nprog_id:\t{}", link.prog.id);
        let _ = match link.target() {
            Target::Event { type_, config } => write!(
                out,
                "type:\t{type_}\nconfig:\t{config}\nevent_type:\tevent\n"
            ),
            Target::Tracepoint(name) => write!(
                out,
                "tp_name:\t{}\nevent_type:\ttracepoint\n",
                name.unwrap_or_default()
            ),
        };
        let _ = writeln!(out, "cookie:\t{}", link.cookie);
    }

    fn as_any(&self) -> Option<&dyn core::any::Any> {
        Some(self)
    }
}
