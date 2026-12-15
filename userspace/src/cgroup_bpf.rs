// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! BPF cgroup programs: the cgroup-v2 device controller.
//!
//! Cgroup v2 has no `devices.allow` file. Linux enforces device access with
//! `BPF_PROG_TYPE_CGROUP_DEVICE` programs attached to a cgroup with
//! `BPF_PROG_ATTACH(BPF_CGROUP_DEVICE)`, and runc, crun and systemd
//! (`DeviceAllow=`) all build their device policy that way. This module is
//! `kernel/bpf/cgroup.c` for that one attach type:
//!
//! * [`attach`] / [`detach`] / [`query`] keep each cgroup's program list and
//!   its `BPF_F_ALLOW_OVERRIDE` / `BPF_F_ALLOW_MULTI` mode with Linux's rules
//!   (`__cgroup_bpf_attach`, `hierarchy_allows_attach`,
//!   `find_attach_entry`, `find_detach_entry`, `__cgroup_bpf_query`).
//! * [`check_dev_permission`] is `__cgroup_bpf_check_dev_permission`: it
//!   runs the caller's effective program array (`compute_effective_progs`)
//!   and denies with `EPERM` unless every program allows. The open and mknod
//!   paths call it where Linux calls `devcgroup_inode_permission` and
//!   `devcgroup_inode_mknod`.
//!
//! The effective array is computed on demand from the parent chain rather
//! than cached per cgroup: the chain is short, and an empty chain (the
//! common case) costs one lock per level.
//!
//! // LINUX-GAP: `BPF_LINK_CREATE` cgroup links and the `BPF_F_BEFORE` /
//! `BPF_F_AFTER` / `BPF_F_PREORDER` ordering flags are not implemented;
//! loaders fall back to `BPF_PROG_ATTACH`, which runc, crun and systemd use
//! for device programs. Threads of a threaded cgroup are checked against
//! their process's cgroup.

use alloc::sync::Arc;
use alloc::vec::Vec;

use narf_bpf::prog::BpfProg;
use narf_filesystem::cgroupfs::{self, Cgroup};
use narf_lib::sync::IrqSafeSpinLock;

use crate::errno::{E2BIG, EINVAL, ENOENT, EPERM, ESTALE};

/// `BPF_CGROUP_DEVICE` in `enum bpf_attach_type`.
pub(crate) const BPF_CGROUP_DEVICE: u32 = 6;

/// `BPF_F_ALLOW_OVERRIDE`.
pub(crate) const BPF_F_ALLOW_OVERRIDE: u32 = 1 << 0;
/// `BPF_F_ALLOW_MULTI`.
pub(crate) const BPF_F_ALLOW_MULTI: u32 = 1 << 1;
/// `BPF_F_REPLACE`.
pub(crate) const BPF_F_REPLACE: u32 = 1 << 2;
/// `BPF_F_QUERY_EFFECTIVE`.
pub(crate) const BPF_F_QUERY_EFFECTIVE: u32 = 1 << 0;

/// `BPF_CGROUP_MAX_PROGS`.
const MAX_PROGS: usize = 64;

/// `BPF_DEVCG_DEV_BLOCK` / `BPF_DEVCG_DEV_CHAR`.
pub(crate) const DEVCG_DEV_BLOCK: u32 = 1;
pub(crate) const DEVCG_DEV_CHAR: u32 = 2;
/// `BPF_DEVCG_ACC_MKNOD` / `_READ` / `_WRITE`.
pub(crate) const DEVCG_ACC_MKNOD: u32 = 1;
pub(crate) const DEVCG_ACC_READ: u32 = 2;
pub(crate) const DEVCG_ACC_WRITE: u32 = 4;

/// One cgroup's `cgrp->bpf.progs[atype]`, `flags[atype]` and
/// `revisions[atype]` for `BPF_CGROUP_DEVICE`. Immutable once stored:
/// every change builds a new value under [`ATTACH_LOCK`], so a device check
/// reads a consistent snapshot without taking that lock.
struct Attached {
    flags: u32,
    progs: Vec<Arc<BpfProg>>,
    revision: u64,
}

/// `cgroup_bpf_mutex`: serialises every read-modify-write of the attachment
/// tables. Device checks do not take it.
static ATTACH_LOCK: IrqSafeSpinLock<()> = IrqSafeSpinLock::new(());

fn attached(cg: &Cgroup) -> Option<Arc<Attached>> {
    cg.attachment(BPF_CGROUP_DEVICE)
        .and_then(|a| a.downcast::<Attached>().ok())
}

fn store(cg: &Cgroup, flags: u32, progs: Vec<Arc<BpfProg>>, revision: u64) {
    let value: cgroupfs::CgroupAttachment = Arc::new(Attached {
        flags: if progs.is_empty() { 0 } else { flags },
        progs,
        revision,
    });
    cg.set_attachment(BPF_CGROUP_DEVICE, Some(value));
}

/// `hierarchy_allows_attach`: an ancestor holding one non-overridable
/// program forbids attaching below it.
fn hierarchy_allows_attach(cg: &Cgroup) -> bool {
    let mut p = cg.parent_cgroup().cloned();
    while let Some(c) = p {
        if let Some(a) = attached(&c) {
            if a.flags & BPF_F_ALLOW_MULTI != 0 {
                return true;
            }
            if a.progs.len() == 1 {
                return a.flags & BPF_F_ALLOW_OVERRIDE != 0;
            }
        }
        p = c.parent_cgroup().cloned();
    }
    true
}

/// `__cgroup_bpf_attach` for a program (not a link). `replace` is the
/// program `BPF_F_REPLACE` names; `expected_revision` 0 means "any".
pub(crate) fn attach(
    cg: &Arc<Cgroup>,
    prog: Arc<BpfProg>,
    flags: u32,
    replace: Option<Arc<BpfProg>>,
    expected_revision: u64,
) -> Result<(), i64> {
    if (flags & BPF_F_ALLOW_OVERRIDE != 0 && flags & BPF_F_ALLOW_MULTI != 0)
        || (flags & BPF_F_REPLACE != 0 && flags & BPF_F_ALLOW_MULTI == 0)
        || replace.is_some() != (flags & BPF_F_REPLACE != 0)
    {
        return Err(-EINVAL);
    }
    let saved_flags = flags & (BPF_F_ALLOW_OVERRIDE | BPF_F_ALLOW_MULTI);
    let _guard = ATTACH_LOCK.lock();
    let old = attached(cg);
    let (cur_flags, mut progs, revision) = match &old {
        Some(a) => (a.flags, a.progs.clone(), a.revision),
        None => (0, Vec::new(), 0),
    };
    if expected_revision != 0 && expected_revision != revision {
        return Err(-ESTALE);
    }
    if !hierarchy_allows_attach(cg) {
        return Err(-EPERM);
    }
    if !progs.is_empty() && cur_flags != saved_flags {
        return Err(-EPERM);
    }
    if progs.len() >= MAX_PROGS {
        return Err(-E2BIG);
    }
    // `find_attach_entry`.
    let slot = if saved_flags & BPF_F_ALLOW_MULTI == 0 {
        if progs.is_empty() {
            None
        } else {
            Some(0)
        }
    } else {
        let is_replace = |p: &Arc<BpfProg>| replace.as_ref().is_some_and(|r| Arc::ptr_eq(p, r));
        if progs
            .iter()
            .any(|p| Arc::ptr_eq(p, &prog) && !is_replace(&prog))
        {
            return Err(-EINVAL);
        }
        match &replace {
            Some(_) => Some(progs.iter().position(is_replace).ok_or(-ENOENT)?),
            None => None,
        }
    };
    match slot {
        Some(i) => progs[i] = prog,
        None => progs.push(prog),
    }
    store(cg, saved_flags, progs, revision + 1);
    drop(_guard);
    // The previous snapshot (and any program it alone held) is released
    // outside the lock.
    drop(old);
    Ok(())
}

/// `__cgroup_bpf_detach` for a program. `prog` is `None` when
/// `attach_bpf_fd` named no device program, which Linux accepts only in the
/// single-program modes (and then, for a program other than the attached
/// one, only from `CAP_NET_ADMIN`/`CAP_SYS_ADMIN`: `net_capable`).
pub(crate) fn detach(
    cg: &Arc<Cgroup>,
    prog: Option<&Arc<BpfProg>>,
    expected_revision: u64,
    net_capable: bool,
) -> Result<(), i64> {
    let _guard = ATTACH_LOCK.lock();
    let old = attached(cg);
    let (flags, mut progs, revision) = match &old {
        Some(a) => (a.flags, a.progs.clone(), a.revision),
        None => (0, Vec::new(), 0),
    };
    if expected_revision != 0 && expected_revision != revision {
        return Err(-ESTALE);
    }
    // `find_detach_entry`.
    let i = if flags & BPF_F_ALLOW_MULTI == 0 {
        let first = progs.first().ok_or(-ENOENT)?;
        if !prog.is_some_and(|p| Arc::ptr_eq(p, first)) && !net_capable {
            return Err(-EPERM);
        }
        0
    } else {
        let p = prog.ok_or(-EINVAL)?;
        progs
            .iter()
            .position(|q| Arc::ptr_eq(q, p))
            .ok_or(-ENOENT)?
    };
    let removed = progs.remove(i);
    store(cg, flags, progs, revision + 1);
    drop(_guard);
    drop(old);
    drop(removed);
    Ok(())
}

/// The answer to `BPF_PROG_QUERY` on one cgroup.
#[derive(Debug)]
pub(crate) struct QueryResult {
    /// `query.attach_flags`: the cgroup's mode, 0 for an effective query.
    pub(crate) attach_flags: u32,
    /// Program ids, attached or effective, in Linux's order.
    pub(crate) ids: Vec<u32>,
    /// `query.revision`: 0 for an effective query.
    pub(crate) revision: u64,
}

/// `__cgroup_bpf_query` for `BPF_CGROUP_DEVICE`.
pub(crate) fn query(cg: &Arc<Cgroup>, effective: bool) -> QueryResult {
    if effective {
        return QueryResult {
            attach_flags: 0,
            ids: effective_progs(cg).iter().map(|p| p.id).collect(),
            revision: 0,
        };
    }
    let _guard = ATTACH_LOCK.lock();
    match attached(cg) {
        Some(a) => QueryResult {
            attach_flags: a.flags,
            ids: a.progs.iter().map(|p| p.id).collect(),
            revision: a.revision,
        },
        None => QueryResult {
            attach_flags: 0,
            ids: Vec::new(),
            revision: 0,
        },
    }
}

/// `compute_effective_progs`: the cgroup's own programs, then each
/// ancestor's when nothing below it attached any or it is
/// `BPF_F_ALLOW_MULTI`.
fn effective_progs(cg: &Arc<Cgroup>) -> Vec<Arc<BpfProg>> {
    let mut out = Vec::new();
    let mut p = Some(cg.clone());
    while let Some(c) = p {
        if let Some(a) = attached(&c) {
            if out.is_empty() || a.flags & BPF_F_ALLOW_MULTI != 0 {
                out.extend(a.progs.iter().cloned());
            }
        }
        p = c.parent_cgroup().cloned();
    }
    out
}

/// `__cgroup_bpf_check_dev_permission` for the process `pid` (outer pid):
/// `dev_type` is [`DEVCG_DEV_BLOCK`] or [`DEVCG_DEV_CHAR`], `access` a
/// mask of the `DEVCG_ACC_*` bits. `Err(-EPERM)` unless every effective
/// program returns 1; no programs allow everything.
pub(crate) fn check_dev_permission(
    pid: u64,
    dev_type: u32,
    major: u32,
    minor: u32,
    access: u32,
) -> Result<(), i64> {
    let Some(cg) = cgroupfs::task_cgroup(pid) else {
        return Ok(());
    };
    let progs = effective_progs(&cg);
    if progs.is_empty() {
        return Ok(());
    }
    let access_type = (access << 16) | dev_type;
    let mut allowed = true;
    // `bpf_prog_run_array_cg` runs every program even after one denies.
    for prog in &progs {
        // A declined run (no per-CPU stack) fails closed.
        let verdict = prog
            .run_cgroup_device(access_type, major, minor)
            .unwrap_or(0);
        if verdict & 1 == 0 {
            allowed = false;
        }
    }
    if allowed {
        Ok(())
    } else {
        Err(-EPERM)
    }
}

/// Linux `new_decode_dev` major/minor of a 32-bit `dev_t`.
pub(crate) fn decode_dev(dev: u64) -> (u32, u32) {
    let dev = dev as u32;
    ((dev & 0xfff00) >> 8, (dev & 0xff) | ((dev >> 12) & 0xfff00))
}
