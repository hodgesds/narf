// SPDX-License-Identifier: GPL-2.0-only
// SPDX-FileCopyrightText: NARF contributors
// Copyright (c) 2017 - 2018 Covalent IO, Inc. http://covalent.io
// Linux sources for portions of this file:
// - net/core/sock_map.c (GPL-2.0)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.3-rc4/net/core/sock_map.c
//   Original authors: Covalent IO, Inc.
//   sock_map_get_from_fd, sock_map_prog_detach, sock_map_bpf_prog_query,
//   sock_map_link_create and the link update / detach / fill_info ops: their
//   argument checks and errnos.
// Related Linux source (v7.3-rc4): kernel/bpf/syscall.c (bpf_prog_attach,
// bpf_prog_detach, bpf_prog_query, link_create, link_update, link_detach
// for the sockmap attach types), include/uapi/linux/bpf.h.
// Modified for NARF (Rust rewrite). Attribution updated 2026-12-16.
// Linux kernel credits: see LICENSES.md.

//! `bpf(2)` attach commands for the sockmap attach types
//! (`BPF_SK_SKB_STREAM_PARSER`, `BPF_SK_SKB_STREAM_VERDICT`,
//! `BPF_SK_MSG_VERDICT`, `BPF_SK_SKB_VERDICT`): the target is a sockmap or
//! sockhash fd, and the program goes into one of the map's four slots
//! (`narf_bpf::sockmap::SockMap`), from where each socket added afterwards
//! takes it.
//!
//! Reached from `sys_bpf_attach.rs`, which routes these four attach types here
//! before its hook table; a sockmap link fd is a
//! `narf_bpf::sockmap::SockmapLinkFile`, which `BPF_LINK_UPDATE` and
//! `BPF_LINK_DETACH` try before a hook link.
//!
//! // LINUX-GAP: a sockmap link is not in the link id table, so
//! `BPF_LINK_GET_FD_BY_ID` and `BPF_LINK_GET_NEXT_ID` do not see it and it
//! cannot be pinned in bpffs; `BPF_OBJ_GET_INFO_BY_FD` on its fd reports the
//! `BPF_LINK_TYPE_SOCKMAP` info.

use narf_lib::tcb_arena::TcbArc;
use super::*;

use alloc::sync::Arc;

use narf_bpf::map::{BpfMap, MapFile};
use narf_bpf::prog::{BpfProg, ProgFile};
use narf_bpf::sockmap::{SockmapLink, SockmapLinkFile, Which};

// `struct { … }` (PROG_ATTACH / PROG_DETACH) field offsets.
const PA_TARGET: usize = 0;
const PA_ATTACH_BPF_FD: usize = 4;
const PA_ATTACH_FLAGS: usize = 12;
/// `replace_bpf_fd`, a union with `relative_fd`.
const PA_REPLACE_BPF_FD: usize = 16;
const PA_EXPECTED_REVISION: usize = 24;
// LINK_CREATE.
const LC_PROG_FD: usize = 0;
const LC_TARGET: usize = 4;
const LC_FLAGS: usize = 12;
// LINK_UPDATE.
const LU_NEW_PROG_FD: usize = 4;
const LU_OLD_PROG_FD: usize = 12;
// PROG_QUERY.
const Q_TARGET: usize = 0;
const Q_QUERY_FLAGS: usize = 8;
const Q_ATTACH_FLAGS: usize = 12;
const Q_PROG_IDS: usize = 16;
const Q_COUNT: usize = 24;

/// `BPF_F_ATTACH_MASK_BASE`: `ALLOW_OVERRIDE | ALLOW_MULTI | REPLACE`.
const BPF_F_ATTACH_MASK_BASE: u32 = 0x7;
/// `BPF_F_REPLACE` on `BPF_LINK_UPDATE`.
const BPF_F_REPLACE: u32 = 1 << 2;

fn u32_at(buf: &[u8], off: usize) -> u32 {
    u32::from_le_bytes([buf[off], buf[off + 1], buf[off + 2], buf[off + 3]])
}

fn u64_at(buf: &[u8], off: usize) -> u64 {
    let mut b = [0u8; 8];
    b.copy_from_slice(&buf[off..off + 8]);
    u64::from_le_bytes(b)
}

fn errno(e: i32) -> i64 {
    -i64::from(e)
}

/// `bpf_prog_get(fd)`: `-EBADF`, or `-EINVAL` for an fd that is not a
/// program.
fn prog_from_fd(fd: u32) -> Result<Arc<BpfProg>, i64> {
    let ops = match fd::with_table(current_task_id(), |t| t.get(fd).map(|e| e.ops.clone())) {
        Some(Some(o)) => o,
        _ => return Err(-EBADF),
    };
    ops.as_any()
        .and_then(|a| a.downcast_ref::<ProgFile>())
        .map(ProgFile::prog)
        .ok_or(-EINVAL)
}

/// `__bpf_map_get(fd)`: `-EBADF`, or `-EINVAL` for an fd that is not a map.
fn map_from_fd(fd: u32) -> Result<Arc<BpfMap>, i64> {
    let ops = match fd::with_table(current_task_id(), |t| t.get(fd).map(|e| e.ops.clone())) {
        Some(Some(o)) => o,
        _ => return Err(-EBADF),
    };
    ops.as_any()
        .and_then(|a| a.downcast_ref::<MapFile>())
        .map(MapFile::map)
        .ok_or(-EINVAL)
}

/// The sockmap link behind `fd`, if it is one.
pub(crate) fn sockmap_link_from_fd(fd: u32) -> Option<Arc<SockmapLink>> {
    let ops = fd::with_table(current_task_id(), |t| t.get(fd).map(|e| e.ops.clone()))??;
    ops.as_any()
        .and_then(|a| a.downcast_ref::<SockmapLinkFile>())
        .map(SockmapLinkFile::link)
}

/// `bpf_prog_attach` → `sock_map_get_from_fd`.
pub(crate) fn prog_attach(attr: &[u8], which: Which) -> i64 {
    let flags = u32_at(attr, PA_ATTACH_FLAGS);
    if flags & !BPF_F_ATTACH_MASK_BASE != 0
        || u32_at(attr, PA_REPLACE_BPF_FD) != 0
        || u64_at(attr, PA_EXPECTED_REVISION) != 0
    {
        return -EINVAL;
    }
    // bpf_prog_get_type(attach_bpf_fd, ptype).
    let prog = match prog_from_fd(u32_at(attr, PA_ATTACH_BPF_FD)) {
        Ok(p) => p,
        Err(e) => return e,
    };
    if prog.linux_prog_type() != Some(which.prog_type()) {
        return -EINVAL;
    }
    // sock_map_get_from_fd: no attach flags, no replace fd.
    if flags != 0 {
        return -EINVAL;
    }
    let map = match map_from_fd(u32_at(attr, PA_TARGET)) {
        Ok(m) => m,
        Err(e) => return e,
    };
    // sock_map_progs() is NULL for any other map: sock_map_prog_link_lookup.
    let Some(sm) = map.sockmap() else {
        return -EOPNOTSUPP;
    };
    match sm.prog_attach(which, &prog) {
        Ok(()) => 0,
        Err(e) => errno(e),
    }
}

/// `bpf_prog_detach` → `sock_map_prog_detach`: the program named by
/// `attach_bpf_fd` leaves the slot, if it is the one there.
pub(crate) fn prog_detach(attr: &[u8], which: Which) -> i64 {
    if u32_at(attr, PA_ATTACH_FLAGS) != 0
        || u32_at(attr, PA_REPLACE_BPF_FD) != 0
        || u64_at(attr, PA_EXPECTED_REVISION) != 0
    {
        return -EINVAL;
    }
    let map = match map_from_fd(u32_at(attr, PA_TARGET)) {
        Ok(m) => m,
        Err(e) => return e,
    };
    let prog = match prog_from_fd(u32_at(attr, PA_ATTACH_BPF_FD)) {
        Ok(p) => p,
        Err(e) => return e,
    };
    if prog.linux_prog_type() != Some(which.prog_type()) {
        return -EINVAL;
    }
    let Some(sm) = map.sockmap() else {
        return -EOPNOTSUPP;
    };
    match sm.prog_detach(which, &prog) {
        Ok(()) => 0,
        Err(e) => errno(e),
    }
}

/// `sock_map_bpf_prog_query`: `prog_cnt` 0 or 1 and the program's id.
pub(crate) fn prog_query(attr_uptr: u64, attr: &[u8], which: Which) -> i64 {
    if u32_at(attr, Q_QUERY_FLAGS) != 0 {
        return -EINVAL;
    }
    let map = match map_from_fd(u32_at(attr, Q_TARGET)) {
        Ok(m) => m,
        Err(e) => return e,
    };
    let (ret, id) = match map.sockmap() {
        None => (-EOPNOTSUPP, None),
        Some(sm) => match sm.prog_query(which) {
            Ok(id) => (0, id),
            Err(e) => (errno(e), None),
        },
    };
    let capacity = u32_at(attr, Q_COUNT);
    let prog_ids = u64_at(attr, Q_PROG_IDS);
    // `prog_cnt` reports the attached program whether or not the caller
    // gave room for its id.
    let count = u32::from(id.is_some());
    let write_id = id.filter(|_| capacity != 0 && prog_ids != 0);
    let put = |off: u64, bytes: &[u8]| -> Result<(), i64> {
        // SAFETY: one field of the caller's buffer, range-checked inside
        // `copy_to_user`, which brackets SMAP and turns a fault into EFAULT.
        unsafe { copy_to_user(off, bytes) }.map_err(|_| -EFAULT)
    };
    let wrote = put(attr_uptr + Q_ATTACH_FLAGS as u64, &0u32.to_le_bytes())
        .and_then(|()| match write_id {
            Some(id) => put(prog_ids, &id.to_le_bytes()),
            None => Ok(()),
        })
        .and_then(|()| put(attr_uptr + Q_COUNT as u64, &count.to_le_bytes()));
    match wrote {
        Ok(()) => ret,
        Err(e) => e,
    }
}

/// `link_create` → `sock_map_link_create`.
pub(crate) fn link_create(attr: &[u8], which: Which) -> i64 {
    let prog = match prog_from_fd(u32_at(attr, LC_PROG_FD)) {
        Ok(p) => p,
        Err(e) => return e,
    };
    // bpf_prog_attach_check_attach_type.
    if prog.linux_prog_type() != Some(which.prog_type()) {
        return -EINVAL;
    }
    if u32_at(attr, LC_FLAGS) != 0 {
        return -EINVAL;
    }
    let map = match map_from_fd(u32_at(attr, LC_TARGET)) {
        Ok(m) => m,
        Err(e) => return e,
    };
    if map.sockmap().is_none() {
        return -EINVAL;
    }
    let link = match SockmapLink::create(map, which, prog) {
        Ok(l) => l,
        Err(e) => return errno(e),
    };
    // A failed install drops the file and with it the link, which empties
    // the slot again.
    let ops: TcbArc<dyn narf_filesystem::FileOps> = TcbArc::new(SockmapLinkFile::new(link));
    match fd::install(
        current_task_id(),
        crate::fd::FdEntry {
            ops,
            offset: 0,
            flags: crate::fd::FD_CLOEXEC,
            status_flags: 0,
        },
    ) {
        Some(n) => n as i64,
        None => -EMFILE,
    }
}

/// `link_update` → `sock_map_link_update_prog`.
pub(crate) fn link_update(link: &SockmapLink, attr: &[u8], flags: u32) -> i64 {
    let new_prog = match prog_from_fd(u32_at(attr, LU_NEW_PROG_FD)) {
        Ok(p) => p,
        Err(e) => return e,
    };
    let old_prog = if flags & BPF_F_REPLACE != 0 {
        match prog_from_fd(u32_at(attr, LU_OLD_PROG_FD)) {
            Ok(p) => Some(p),
            Err(e) => return e,
        }
    } else if u32_at(attr, LU_OLD_PROG_FD) != 0 {
        return -EINVAL;
    } else {
        None
    };
    match link.update(new_prog, old_prog.as_ref()) {
        Ok(()) => 0,
        Err(e) => errno(e),
    }
}

/// `link_detach` → `sock_map_link_detach`. A second detach is a no-op, as
/// Linux's.
pub(crate) fn link_detach(link: &SockmapLink) -> i64 {
    link.detach();
    0
}
